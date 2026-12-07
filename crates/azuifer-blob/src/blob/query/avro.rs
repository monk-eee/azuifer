//! The Avro object container Query Blob Contents answers with: a union of four record types
//! (`resultData`, `error`, `progress`, `end`) in the schema, then a block per record.

const SCHEMA: &str = r#"[{"type":"record","name":"com.microsoft.azure.storage.queryBlobContents.resultData","fields":[{"name":"data","type":"bytes"}]},{"type":"record","name":"com.microsoft.azure.storage.queryBlobContents.error","fields":[{"name":"fatal","type":"boolean"},{"name":"name","type":"string"},{"name":"description","type":"string"},{"name":"position","type":"long"}]},{"type":"record","name":"com.microsoft.azure.storage.queryBlobContents.progress","fields":[{"name":"bytesScanned","type":"long"},{"name":"totalBytes","type":"long"}]},{"type":"record","name":"com.microsoft.azure.storage.queryBlobContents.end","fields":[{"name":"totalBytes","type":"long"}]}]"#;

const DATA: i64 = 0;
const ERROR: i64 = 1;
const PROGRESS: i64 = 2;
const END: i64 = 3;

/// Appends an Avro `long`: zigzag, then base-128 with the low group first.
fn long(out: &mut Vec<u8>, value: i64) {
    let mut n = ((value << 1) ^ (value >> 63)).cast_unsigned();
    while n >= 0x80 {
        out.push((n & 0x7f) as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

fn bytes(out: &mut Vec<u8>, value: &[u8]) {
    long(out, count(value.len() as u64));
    out.extend_from_slice(value);
}

fn count(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

pub(super) struct Writer {
    stream: Vec<u8>,
    record: Vec<u8>,
    sync: [u8; 16],
}

impl Writer {
    pub(super) fn new() -> Self {
        let sync = *uuid::Uuid::new_v4().as_bytes();
        let mut stream = b"Obj\x01".to_vec();
        long(&mut stream, 1);
        bytes(&mut stream, b"avro.schema");
        bytes(&mut stream, SCHEMA.as_bytes());
        long(&mut stream, 0);
        stream.extend_from_slice(&sync);
        Self {
            stream,
            record: Vec::new(),
            sync,
        }
    }

    fn write(&mut self, kind: i64, fields: impl FnOnce(&mut Vec<u8>)) {
        self.record.clear();
        long(&mut self.record, kind);
        fields(&mut self.record);
        long(&mut self.stream, 1);
        bytes(&mut self.stream, &self.record);
        self.stream.extend_from_slice(&self.sync);
    }

    pub(super) fn data(&mut self, payload: &[u8]) {
        self.write(DATA, |record| bytes(record, payload));
    }

    pub(super) fn progress(&mut self, scanned: u64, total: u64) {
        self.write(PROGRESS, |record| {
            long(record, count(scanned));
            long(record, count(total));
        });
    }

    pub(super) fn end(&mut self, total: u64) {
        self.write(END, |record| long(record, count(total)));
    }

    pub(super) fn error(&mut self, fatal: bool, name: &str, description: &str, position: u64) {
        self.write(ERROR, |record| {
            record.push(u8::from(fatal));
            bytes(record, name.as_bytes());
            bytes(record, description.as_bytes());
            long(record, count(position));
        });
    }

    pub(super) fn finish(self) -> Vec<u8> {
        self.stream
    }

    pub(super) fn encoded_len(&self) -> usize {
        self.stream.len()
    }
}

/// A decoded record, so tests assert on payloads rather than on bytes that the random sync
/// marker or the schema header could also contain.
#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Record {
    Data(String),
    Error {
        fatal: bool,
        name: String,
        description: String,
        position: u64,
    },
    Progress {
        scanned: u64,
        total: u64,
    },
    End(u64),
}

/// Decodes a stream produced by [`Writer`], panicking on anything it would not write.
#[cfg(test)]
pub(super) fn records(stream: &[u8]) -> Vec<Record> {
    struct Input<'a>(&'a [u8]);
    impl<'a> Input<'a> {
        fn take(&mut self, size: usize) -> &'a [u8] {
            let (head, rest) = self.0.split_at(size);
            self.0 = rest;
            head
        }
        fn long(&mut self) -> i64 {
            let mut bits = 0u64;
            for shift in (0..64).step_by(7) {
                let byte = self.take(1)[0];
                bits |= u64::from(byte & 0x7f) << shift;
                if byte & 0x80 == 0 {
                    return (bits >> 1).cast_signed() ^ -(bits & 1).cast_signed();
                }
            }
            panic!("overlong Avro long")
        }
        fn count(&mut self) -> u64 {
            u64::try_from(self.long()).expect("non-negative Avro count")
        }
        fn bytes(&mut self) -> &'a [u8] {
            let size = usize::try_from(self.count()).expect("Avro length fits usize");
            self.take(size)
        }
        fn text(&mut self) -> String {
            String::from_utf8(self.bytes().to_vec()).expect("UTF-8 Avro string")
        }
    }
    let mut input = Input(stream);
    assert_eq!(input.take(4), b"Obj\x01");
    assert_eq!(input.long(), 1);
    assert_eq!(input.bytes(), b"avro.schema");
    assert_eq!(input.bytes(), SCHEMA.as_bytes());
    assert_eq!(input.long(), 0);
    let sync = input.take(16);
    let mut records = Vec::new();
    while !input.0.is_empty() {
        let count = input.count();
        let mut block = Input(input.bytes());
        assert_eq!(input.take(16), sync, "block sync marker");
        for _ in 0..count {
            records.push(match block.long() {
                DATA => Record::Data(block.text()),
                ERROR => Record::Error {
                    fatal: block.take(1) == [1],
                    name: block.text(),
                    description: block.text(),
                    position: block.count(),
                },
                PROGRESS => Record::Progress {
                    scanned: block.count(),
                    total: block.count(),
                },
                END => Record::End(block.count()),
                other => panic!("unknown union index {other}"),
            });
        }
        assert!(block.0.is_empty(), "trailing bytes in Avro block");
    }
    records
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn longs_use_zigzag_varints() {
        let encode = |value| {
            let mut out = Vec::new();
            long(&mut out, value);
            out
        };
        assert_eq!(encode(0), [0]);
        assert_eq!(encode(-1), [1]);
        assert_eq!(encode(1), [2]);
        assert_eq!(encode(64), [0x80, 0x01]);
        assert_eq!(encode(-65), [0x81, 0x01]);
    }

    #[test]
    fn the_container_frames_records_between_sync_markers() {
        let mut writer = Writer::new();
        writer.data(b"hi");
        writer.end(2);
        let file = writer.finish();
        assert!(file.starts_with(b"Obj\x01"));
        let sync = &file[file.len() - 16..];
        assert_eq!(file.windows(16).filter(|window| *window == sync).count(), 3);
        let end_block = &file[file.len() - 16 - 4..file.len() - 16];
        assert_eq!(end_block, [2, 4, 6, 4]);
    }

    #[test]
    fn schema_uses_fully_qualified_record_names_for_sdk_parsers() {
        let records: Vec<serde_json::Value> = serde_json::from_str(SCHEMA).unwrap();
        let names: Vec<&str> = records
            .iter()
            .map(|r| r["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            [
                "com.microsoft.azure.storage.queryBlobContents.resultData",
                "com.microsoft.azure.storage.queryBlobContents.error",
                "com.microsoft.azure.storage.queryBlobContents.progress",
                "com.microsoft.azure.storage.queryBlobContents.end",
            ]
        );
        assert!(records.iter().all(|r| r.get("namespace").is_none()));
    }
}
