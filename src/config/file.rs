use super::{FileConfig, MIB};
use crate::error::{Result, ensure};
use ohno::IntoAppError as _;
use std::{fs::File, io::Read as _, path::Path};

pub(super) fn read_file(path: Option<&Path>) -> Result<FileConfig> {
    let Some(path) = path else {
        return Ok(FileConfig::default());
    };
    const LIMIT: u64 = 16 * MIB;
    let mut text = String::new();
    File::open(path)
        .into_app_err("could not open configuration")?
        .take(LIMIT + 1)
        .read_to_string(&mut text)
        .into_app_err("could not read configuration")?;
    ensure!(text.len() as u64 <= LIMIT, "configuration exceeds 16 MiB");
    toml::from_str(&text).map_err(|error| {
        ohno::app_err!(
            "invalid configuration TOML at byte {}",
            error.span().map_or(0, |span| span.start)
        )
    })
}
