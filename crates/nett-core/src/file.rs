//! Reads of local files with a caller-supplied byte limit.
//! Opening a path here follows symlinks. The privileged installer has its own open policy.

use std::io::Read as _;
use std::path::Path;

/// Reads a regular file of at most `max` bytes; `Ok(None)` when it does not exist.
pub fn read_bounded(path: &Path, max: u64) -> std::io::Result<Option<Vec<u8>>> {
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    let mut bytes = Vec::new();
    file.take(max.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(std::io::Error::other(format!(
            "{} is larger than {max} bytes",
            path.display()
        )));
    }
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_maximum_file_limit_still_reads_the_contents() {
        let file = tempfile::NamedTempFile::new().expect("temporary file");
        std::fs::write(file.path(), b"abc").expect("write");
        assert_eq!(
            read_bounded(file.path(), u64::MAX).expect("read"),
            Some(b"abc".to_vec())
        );
    }

    #[test]
    fn a_bounded_read_distinguishes_missing_large_and_non_regular_files() {
        let tmp = tempfile::tempdir().expect("temporary directory");
        let dir = tmp.path();
        let file = dir.join("desired.json");
        std::fs::write(&file, [b' '; 11]).expect("written");
        assert!(read_bounded(&file, 10).is_err());
        assert_eq!(
            read_bounded(&file, 11)
                .expect("small enough")
                .map(|b| b.len()),
            Some(11)
        );
        assert_eq!(
            read_bounded(&dir.join("missing"), 10).expect("no error"),
            None
        );
        assert!(read_bounded(dir, 10).is_err());
    }
}
