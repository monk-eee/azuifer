use crate::domain::{Error, Result};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use crc::{CRC_64_NVME, Crc, Table};
use md5::{Digest as _, Md5};

/// Sixteen lookup lanes: one lane hashes slower than MD5 and capped every upload.
type Lanes = Table<16>;
static CRC64: Crc<u64, Lanes> = Crc::<u64, Lanes>::new(&CRC_64_NVME);

pub(crate) type Crc64 = crc::Digest<'static, u64, Lanes>;

/// Computes the wire CRC of a retained extent without loading the entire blob.
pub fn read_crc64(mut reader: impl std::io::Read) -> std::io::Result<String> {
    let mut digest = CRC64.digest();
    let mut buf = [0; 16 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            return Ok(STANDARD.encode(digest.finalize().to_le_bytes()));
        }
        digest.update(&buf[..n]);
    }
}

#[derive(Clone, Copy)]
pub enum Checksum {
    Md5([u8; 16]),
    Crc64(u64),
}

/// The digests of a body. CRC64 is always computed; MD5 costs a core for the whole transfer,
/// so only the requests that store or return one pay for it.
pub struct Hasher {
    pub(crate) md5: Option<Md5>,
    pub(crate) crc64: Crc64,
}

impl Default for Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Hasher {
    pub fn new() -> Self {
        Self {
            md5: Some(Md5::new()),
            crc64: CRC64.digest(),
        }
    }

    /// Computes an MD5 only when the request declared one to check.
    pub fn declared(checksum: Option<Checksum>) -> Self {
        Self {
            md5: matches!(checksum, Some(Checksum::Md5(_))).then(Md5::new),
            crc64: CRC64.digest(),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        if let Some(md5) = &mut self.md5 {
            md5.update(data);
        }
        self.crc64.update(data);
    }

    pub fn finish(self, expected: Option<Checksum>) -> Result<Checksums> {
        let checksums = Checksums {
            md5: self.md5.map(|md5| md5.finalize().into()),
            crc64: self.crc64.finalize(),
        };
        checksums.verify(expected)?;
        Ok(checksums)
    }
}

pub struct Checksums {
    /// `None` when the request had no use for one ([`Hasher::declared`]).
    pub md5: Option<[u8; 16]>,
    crc64: u64,
}

impl Checksums {
    /// Compares the digests of the bytes seen with the one the request declared.
    pub fn verify(&self, expected: Option<Checksum>) -> Result<()> {
        match expected {
            Some(Checksum::Md5(expected)) if Some(expected) != self.md5 => Err(Error::Md5Mismatch),
            Some(Checksum::Crc64(expected)) if expected != self.crc64 => Err(Error::Crc64Mismatch),
            _ => Ok(()),
        }
    }

    /// Like [`Self::verify`], but carries both digests for operations whose XML error
    /// echoes `UserSpecified*` and `ServerCalculated*` (Put Blob / Put Block From URL).
    pub fn verify_detailed(&self, expected: Option<Checksum>) -> Result<()> {
        match expected {
            Some(Checksum::Md5(user)) => match self.md5 {
                Some(server) if server == user => Ok(()),
                Some(server) => Err(Error::SourceMd5Mismatch { user, server }),
                None => Err(Error::Md5Mismatch),
            },
            Some(Checksum::Crc64(user)) if user != self.crc64 => Err(Error::SourceCrc64Mismatch {
                user,
                server: self.crc64,
            }),
            _ => Ok(()),
        }
    }

    pub fn md5_text(&self) -> Option<String> {
        self.md5.map(|md5| STANDARD.encode(md5))
    }

    pub fn crc64_text(&self) -> String {
        STANDARD.encode(self.crc64.to_le_bytes())
    }

    fn crc64_header(&self) -> (&'static str, String) {
        ("x-ms-content-crc64", self.crc64_text())
    }

    /// A From-URL write answers with the hash kind its source check declared, MD5 otherwise.
    pub fn source_response(&self, declared: Option<Checksum>) -> (&'static str, String) {
        match (declared, self.md5_text()) {
            (Some(Checksum::Crc64(_)), _) | (_, None) => self.crc64_header(),
            (_, Some(md5)) => ("content-md5", md5),
        }
    }

    pub fn response(&self, requested: Option<Checksum>) -> (&'static str, String) {
        match (requested, self.md5_text()) {
            (Some(Checksum::Md5(_)), Some(md5)) => ("content-md5", md5),
            _ => self.crc64_header(),
        }
    }
}
