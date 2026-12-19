//! Keeps service-mode output. Under SCM there is no console, so `println!`/`eprintln!` would be lost.
//!
//! Output goes through a pipe to a writer thread instead of straight to the file, because
//! `println!` panics when a write fails and a full disk must not take the sensor down.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::windows::io::IntoRawHandle;
use std::path::{Path, PathBuf};

const MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;
const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
const STD_ERROR_HANDLE: u32 = -12i32 as u32;

#[link(name = "kernel32")]
extern "system" {
    fn SetStdHandle(std_handle: u32, handle: *mut std::ffi::c_void) -> i32;
}

pub fn default_log_path() -> PathBuf {
    std::env::var_os("PROGRAMDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join(r"InsiEDR\logs\insiedr-service.log")
}

/// Size-capped log with one previous generation (`.log.1`).
struct RotatingLog {
    path: PathBuf,
    max_bytes: u64,
    file: Option<File>,
    written: u64,
}

impl RotatingLog {
    fn open(path: &Path, max_bytes: u64) -> std::io::Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let written = file.metadata()?.len();
        Ok(Self {
            path: path.to_path_buf(),
            max_bytes,
            file: Some(file),
            written,
        })
    }

    fn write_line(&mut self, line: &str) -> std::io::Result<()> {
        if self.written >= self.max_bytes {
            self.file = None;
            let _ = std::fs::rename(&self.path, self.path.with_extension("log.1"));
            self.written = 0;
        }
        if self.file.is_none() {
            self.file = Some(
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&self.path)?,
            );
        }
        if let Some(file) = self.file.as_mut() {
            let entry = format!("{line}\r\n");
            file.write_all(entry.as_bytes())?;
            self.written += entry.len() as u64;
        }
        Ok(())
    }
}

/// Sends this process's stdout and stderr to `path`. `stamp` supplies each line's timestamp.
pub fn redirect_output(path: &Path, stamp: fn() -> String) -> std::io::Result<()> {
    let mut log = RotatingLog::open(path, MAX_LOG_BYTES)?;
    let (reader, writer) = std::io::pipe()?;
    // This thread must never print: it is the reader of its own output.
    std::thread::Builder::new()
        .name("insiedr-log".to_string())
        .spawn(move || {
            let mut reader = BufReader::new(reader);
            let mut buf = Vec::new();
            while matches!(reader.read_until(b'\n', &mut buf), Ok(n) if n > 0) {
                let text = String::from_utf8_lossy(&buf);
                let _ = log.write_line(&format!("{} {}", stamp(), text.trim_end()));
                buf.clear();
            }
        })?;
    // The write end stays open for the life of the process.
    let handle = writer.into_raw_handle();
    for std_handle in [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: `handle` is a valid pipe handle that is never closed.
        if unsafe { SetStdHandle(std_handle, handle.cast()) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_rotates_at_the_cap_and_keeps_one_previous_file() {
        let dir = std::env::temp_dir().join(format!("insiedr-log-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("service.log");
        let mut log = RotatingLog::open(&path, 10).unwrap();
        for line in ["first line", "second line", "third line"] {
            log.write_line(line).unwrap();
        }
        drop(log);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "third line\r\n");
        assert_eq!(
            std::fs::read_to_string(dir.join("service.log.1")).unwrap(),
            "second line\r\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
