//! Injectable terminal prompting, async sleeping, and private-file I/O helpers.
//!
//! Secret reading enforces strict fail-closed semantics on interactive terminals:
//! on Unix TTYs, [`TerminalPrompt`] disables echo via an RAII `EchoGuard` (`stty -echo`
//! / `stty echo` on `Drop`) and refuses to read a PIN if echo cannot be disabled. On
//! non-Unix TTYs, callers must supply `FINTS_PIN` instead.

use std::fs::OpenOptions;
use std::future::Future;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::Path;
use std::pin::Pin as StdPin;
use std::time::Duration;

use jiff::Timestamp;
use rs_fints::{Pin, Tan};
use thiserror::Error;
use zeroize::Zeroizing;

/// Boxed `Send` future returned by [`Sleeper::sleep_until`], keeping the trait object-safe.
pub type BoxFuture<'a, T> = StdPin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Errors raised by terminal secret prompting or private trace file I/O.
#[derive(Debug, Error)]
pub enum IoError {
    /// Failed to read from stdin or write to stderr/files.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    /// Terminal echo could not be disabled safely; fail closed instead of echoing PIN.
    #[error(
        "cannot safely disable terminal echo ({0}); set FINTS_PIN environment variable instead"
    )]
    EchoDisableFailed(String),

    /// Secret value read from prompt or environment failed validation (e.g. empty).
    #[error("invalid secret input: {0}")]
    InvalidSecret(String),
}

/// Injectable prompt and notice seam for interactive PIN/TAN collection and stderr notices.
pub trait Prompt: Send {
    /// Read a banking PIN securely (never echoing to an interactive terminal).
    fn read_pin(&mut self, prompt: &str) -> Result<Pin, IoError>;

    /// Read a single-use TAN from the user.
    fn read_tan(&mut self, prompt: &str) -> Result<Tan, IoError>;

    /// Write a human-readable diagnostic or SCA status notice (routed to stderr in CLI mode).
    fn write_notice(&mut self, message: &str);
}

/// Injectable async deadline sleeper for decoupled pushTAN polling (`challenge.not_before`).
pub trait Sleeper: Send + Sync {
    /// Sleep until `deadline`, returning immediately if `deadline` is already in the past.
    fn sleep_until<'a>(&'a self, deadline: Timestamp) -> BoxFuture<'a, ()>;
}

/// Production [`Sleeper`] backed by `tokio::time::sleep`.
#[derive(Debug, Clone, Copy, Default)]
pub struct TokioSleeper;

impl Sleeper for TokioSleeper {
    fn sleep_until<'a>(&'a self, deadline: Timestamp) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let now = Timestamp::now();
            if deadline > now {
                let delta = deadline.duration_since(now);
                if let Ok(std_dur) = Duration::try_from(delta)
                    && !std_dur.is_zero()
                {
                    tokio::time::sleep(std_dur).await;
                }
            }
        })
    }
}

/// Production [`Prompt`] reading `FINTS_PIN` / stdin (with fail-closed TTY echo suppression)
/// and emitting notices to `stderr`.
#[derive(Debug, Default)]
pub struct TerminalPrompt;

impl TerminalPrompt {
    /// Create a new [`TerminalPrompt`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl Prompt for TerminalPrompt {
    fn read_pin(&mut self, prompt: &str) -> Result<Pin, IoError> {
        if let Ok(raw) = std::env::var("FINTS_PIN") {
            let secret = Zeroizing::new(raw);
            if !secret.is_empty() {
                return Pin::new(secret.as_str())
                    .map_err(|e| IoError::InvalidSecret(e.to_string()));
            }
        }

        let stdin = io::stdin();
        if !stdin.is_terminal() {
            let line = read_line_zeroizing(&mut stdin.lock())?;
            return Pin::new(line.as_str()).map_err(|e| IoError::InvalidSecret(e.to_string()));
        }

        read_tty_pin(prompt)
    }

    fn read_tan(&mut self, prompt: &str) -> Result<Tan, IoError> {
        let mut stderr = io::stderr();
        let _ = write!(stderr, "{prompt}");
        let _ = stderr.flush();

        let stdin = io::stdin();
        read_tan_from_reader(&mut stdin.lock())
    }

    fn write_notice(&mut self, message: &str) {
        let mut stderr = io::stderr();
        let _ = writeln!(stderr, "{message}");
    }
}

fn read_tan_from_reader<R: BufRead>(reader: &mut R) -> Result<Tan, IoError> {
    let line = read_line_zeroizing(reader)?;
    Tan::new(line.trim_ascii()).map_err(|e| IoError::InvalidSecret(e.to_string()))
}

fn read_line_zeroizing<R: BufRead>(reader: &mut R) -> Result<Zeroizing<String>, IoError> {
    let mut buf = Zeroizing::new(String::new());
    let n = reader.read_line(&mut buf)?;
    if n == 0 {
        return Err(IoError::InvalidSecret(
            "reached EOF while reading secret input".to_owned(),
        ));
    }
    while buf.ends_with('\n') || buf.ends_with('\r') {
        buf.pop();
    }
    Ok(buf)
}

#[cfg(unix)]
fn read_tty_pin(prompt: &str) -> Result<Pin, IoError> {
    let mut stderr = io::stderr();
    write!(stderr, "{prompt}")?;
    stderr.flush()?;

    let _guard = EchoGuard::disable_echo()?;
    let stdin = io::stdin();
    let line = read_line_zeroizing(&mut stdin.lock())?;
    Pin::new(line.as_str()).map_err(|e| IoError::InvalidSecret(e.to_string()))
}

#[cfg(not(unix))]
fn read_tty_pin(_prompt: &str) -> Result<Pin, IoError> {
    Err(IoError::EchoDisableFailed(
        "interactive TTY echo suppression is not supported on this platform".to_owned(),
    ))
}

/// RAII guard that disables terminal echo via `stty -echo` and restores `stty echo` on [`Drop`].
#[cfg(unix)]
struct EchoGuard;

#[cfg(unix)]
impl EchoGuard {
    fn disable_echo() -> Result<Self, IoError> {
        use std::process::{Command, Stdio};

        let status = Command::new("stty")
            .arg("-echo")
            .stdin(Stdio::inherit())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| {
                IoError::EchoDisableFailed(format!("failed to execute stty -echo: {e}"))
            })?;

        if !status.success() {
            return Err(IoError::EchoDisableFailed(format!(
                "stty -echo exited with status {status}"
            )));
        }

        Ok(Self)
    }
}

#[cfg(unix)]
impl Drop for EchoGuard {
    fn drop(&mut self) {
        use std::process::{Command, Stdio};

        let _ = Command::new("stty")
            .arg("echo")
            .stdin(Stdio::inherit())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();

        let mut stderr = io::stderr();
        let _ = writeln!(stderr);
    }
}

/// Write `content` to `path` with owner-only permissions (`0o600` on Unix).
///
/// Even if `path` already exists with broader permissions, permissions are tightened
/// to `0o600` on Unix so recorded traces are never world-readable.
pub fn write_private_file(path: &Path, content: &[u8]) -> Result<(), IoError> {
    #[cfg(unix)]
    {
        use std::fs::Permissions;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.set_permissions(Permissions::from_mode(0o600))?;
        file.write_all(content)?;
        file.sync_all()?;
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)?;
        file.write_all(content)?;
        file.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn read_tan_from_reader_trims_surrounding_ascii_whitespace() {
        let mut reader = Cursor::new(b"  \t123456 \r\n".as_slice());

        let tan = read_tan_from_reader(&mut reader).unwrap();

        assert_eq!(tan.expose(), "123456");
    }

    #[test]
    fn read_tan_from_reader_rejects_whitespace_only_input() {
        let mut reader = Cursor::new(b"   \t \n".as_slice());

        let err = read_tan_from_reader(&mut reader).unwrap_err();

        assert!(matches!(err, IoError::InvalidSecret(_)));
    }

    #[test]
    fn read_tan_from_reader_rejects_eof() {
        let mut reader = Cursor::new(b"".as_slice());

        let err = read_tan_from_reader(&mut reader).unwrap_err();

        assert!(matches!(err, IoError::InvalidSecret(_)));
    }

    #[test]
    fn read_line_zeroizing_preserves_leading_and_trailing_spaces_for_pins() {
        let mut reader = Cursor::new(b" my pin \r\n".as_slice());

        let line = read_line_zeroizing(&mut reader).unwrap();

        assert_eq!(line.as_str(), " my pin ");
    }
}
