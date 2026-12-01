// Small always-on log so a failed connection can be diagnosed later without
// asking the user to reproduce it while watching the screen.

use std::{
    io::Write,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

pub fn path() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        let base = std::env::var_os("LOCALAPPDATA")?;
        return Some(
            PathBuf::from(base)
                .join("Foxray")
                .join("logs")
                .join("foxray.log"),
        );
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME")?;
        return Some(
            PathBuf::from(home)
                .join("Library")
                .join("Logs")
                .join("Foxray")
                .join("foxray.log"),
        );
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        if let Some(base) = std::env::var_os("XDG_STATE_HOME") {
            return Some(PathBuf::from(base).join("foxray").join("foxray.log"));
        }
        let home = std::env::var_os("HOME")?;
        Some(
            PathBuf::from(home)
                .join(".local")
                .join("state")
                .join("foxray")
                .join("foxray.log"),
        )
    }
}

pub fn note(message: &str) {
    let Some(path) = path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let Ok(metadata) = std::fs::metadata(&path) else {
        return write(&path, message);
    };
    if metadata.len() > 2 * 1024 * 1024 {
        let _ = std::fs::remove_file(&path);
        write(&path, "log rotated");
    }
    write(&path, message);
}

fn write(path: &PathBuf, message: &str) {
    let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    else {
        return;
    };
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs())
        .unwrap_or_default();
    let _ = writeln!(file, "[{seconds}] {message}");
}

pub fn note_error(context: &str, error: &str) {
    note(&format!("{context}: {error}"));
}
