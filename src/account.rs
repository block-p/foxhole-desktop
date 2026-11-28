use serde_json::Value;
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct FirefoxAccount {
    pub email: String,
    pub verified: bool,
    pub(crate) auth_token: Zeroizing<String>,
}

#[derive(Clone)]
pub enum AccountState {
    NoProfile,
    SignedOut,
    SignedIn(FirefoxAccount),
    Error(String),
}

pub fn open_firefox_sign_in() -> Result<(), String> {
    #[cfg(target_os = "windows")]
    for root in ["PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"] {
        if let Some(root) = env::var_os(root) {
            let firefox = PathBuf::from(root)
                .join("Mozilla Firefox")
                .join("firefox.exe");
            if Command::new(firefox)
                .arg("about:preferences#sync")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .is_ok()
            {
                return Ok(());
            }
        }
    }
    #[cfg(target_os = "linux")]
    let commands: &[(&str, &[&str])] = &[
        ("firefox", &["about:preferences#sync"]),
        ("firefox-esr", &["about:preferences#sync"]),
        (
            "flatpak",
            &["run", "org.mozilla.firefox", "about:preferences#sync"],
        ),
        ("snap", &["run", "firefox", "about:preferences#sync"]),
    ];
    #[cfg(target_os = "macos")]
    let commands: &[(&str, &[&str])] = &[(
        "open",
        &["-a", "Firefox", "--args", "about:preferences#sync"],
    )];
    #[cfg(target_os = "windows")]
    let commands: &[(&str, &[&str])] = &[("firefox.exe", &["about:preferences#sync"])];

    for (program, arguments) in commands {
        let result = Command::new(program)
            .args(*arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        if result.is_ok() {
            return Ok(());
        }
    }
    Err("Could not find Firefox. Install it or open it manually, then sign in.".into())
}

pub fn check_firefox_account() -> AccountState {
    match read_firefox_account() {
        Ok(Some(account)) => AccountState::SignedIn(account),
        Ok(None) => AccountState::SignedOut,
        Err(ProfileError::NoProfile) => AccountState::NoProfile,
        Err(ProfileError::Read(message)) => AccountState::Error(message),
    }
}

enum ProfileError {
    NoProfile,
    Read(String),
}

fn read_firefox_account() -> Result<Option<FirefoxAccount>, ProfileError> {
    let roots = profile_roots();
    if roots.is_empty() {
        return Err(ProfileError::NoProfile);
    }

    let mut profiles = roots
        .iter()
        .flat_map(|root| profile_dirs(root))
        .collect::<Vec<_>>();
    profiles.sort_by_key(|profile| {
        fs::metadata(profile.join("prefs.js"))
            .and_then(|metadata| metadata.modified())
            .ok()
    });
    profiles.reverse();

    read_profiles(profiles)
}

fn read_profiles(profiles: Vec<PathBuf>) -> Result<Option<FirefoxAccount>, ProfileError> {
    let mut first_error = None;
    for profile in profiles {
        let signed_in = profile.join("signedInUser.json");
        let contents = match fs::read_to_string(&signed_in) {
            Ok(contents) => contents,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                first_error.get_or_insert_with(|| {
                    format!(
                        "Firefox profile is not readable. Check its permissions: {}",
                        signed_in.display()
                    )
                });
                continue;
            }
            Err(error) => {
                first_error
                    .get_or_insert_with(|| format!("Could not read Firefox profile: {error}"));
                continue;
            }
        };

        let document: Value = match serde_json::from_str(&contents) {
            Ok(document) => document,
            Err(_) => continue,
        };
        let account = document.get("accountData").unwrap_or(&Value::Null);
        let Some(token) = account.get("sessionToken").and_then(Value::as_str) else {
            continue;
        };
        if !valid_session_token(token) {
            first_error.get_or_insert_with(|| {
                "Firefox returned an invalid sign-in token. Sign in to Firefox again.".into()
            });
            continue;
        }
        let Some(email) = account.get("email").and_then(Value::as_str) else {
            first_error.get_or_insert_with(|| {
                "Firefox account has no email address. Sign in to Firefox again.".into()
            });
            continue;
        };

        return Ok(Some(FirefoxAccount {
            email: email.to_owned(),
            verified: account
                .get("verified")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            auth_token: Zeroizing::new(token.to_ascii_lowercase()),
        }));
    }

    match first_error {
        Some(error) => Err(ProfileError::Read(error)),
        None => Ok(None),
    }
}

fn valid_session_token(token: &str) -> bool {
    token.len() == 64 && token.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn profile_roots() -> Vec<PathBuf> {
    let Some(home) = env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
    else {
        return Vec::new();
    };

    #[cfg(target_os = "linux")]
    let roots = [
        home.join(".mozilla/firefox"),
        home.join("snap/firefox/common/.mozilla/firefox"),
        home.join(".var/app/org.mozilla.firefox/.mozilla/firefox"),
        home.join(".config/mozilla/firefox"),
    ];

    #[cfg(target_os = "macos")]
    let roots = [home.join("Library/Application Support/Firefox")];

    #[cfg(target_os = "windows")]
    let roots = [env::var_os("APPDATA")
        .map(PathBuf::from)
        .or_else(|| {
            env::var_os("USERPROFILE")
                .map(PathBuf::from)
                .map(|p| p.join("AppData/Roaming"))
        })
        .unwrap_or_else(|| home.join("AppData/Roaming"))
        .join("Mozilla/Firefox")];

    roots.into_iter().filter(|path| path.is_dir()).collect()
}

fn profile_dirs(root: &Path) -> Vec<PathBuf> {
    let mut profiles = Vec::new();
    let ini = root.join("profiles.ini");
    if let Ok(contents) = fs::read_to_string(ini) {
        let mut section = String::new();
        let mut values = Vec::<(String, String)>::new();
        let mut sections = Vec::<(String, Vec<(String, String)>)>::new();

        for line in contents.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                if !section.is_empty() {
                    sections.push((section, std::mem::take(&mut values)));
                }
                section = line[1..line.len() - 1].to_owned();
            } else if let Some((key, value)) = line.split_once('=') {
                values.push((key.trim().to_owned(), value.trim().to_owned()));
            }
        }
        if !section.is_empty() {
            sections.push((section, values));
        }

        for (name, entries) in sections {
            if !name.starts_with("Install") && !name.starts_with("Profile") {
                continue;
            }
            let value = |key: &str| {
                entries
                    .iter()
                    .find(|(k, _)| k == key)
                    .map(|(_, v)| v.as_str())
            };
            if let Some(path) = value("Default").filter(|_| name.starts_with("Install")) {
                profiles.push(root.join(path));
            } else if let Some(path) = value("Path") {
                profiles.push(if value("IsRelative") == Some("0") {
                    PathBuf::from(path)
                } else {
                    root.join(path)
                });
            }
        }
    }

    if let Ok(entries) = fs::read_dir(root) {
        profiles.extend(entries.flatten().filter_map(|entry| {
            let path = entry.path();
            let name = path.file_name()?.to_string_lossy();
            (path.is_dir() && name.contains(".default")).then_some(path)
        }));
    }

    profiles.sort();
    profiles.dedup();
    profiles.retain(|path| path.is_dir());
    profiles
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn searches_remaining_profiles_when_first_has_no_session() {
        let directory = tempfile::tempdir().unwrap();
        let first = directory.path().join("first");
        let second = directory.path().join("second");
        fs::create_dir_all(&first).unwrap();
        fs::create_dir_all(&second).unwrap();
        fs::write(first.join("signedInUser.json"), r#"{"accountData":{}}"#).unwrap();
        fs::write(second.join("signedInUser.json"), format!(
            r#"{{"accountData":{{"sessionToken":"{}","email":"person@example.com","verified":true}}}}"#,
            "ab".repeat(32)
        )).unwrap();
        let account = read_profiles(vec![first, second]).ok().flatten().unwrap();
        assert_eq!(account.email, "person@example.com");
        assert!(account.verified);
    }

    #[test]
    fn skips_invalid_profile_but_reports_error_if_none_are_valid() {
        let directory = tempfile::tempdir().unwrap();
        let invalid = directory.path().join("invalid");
        let valid = directory.path().join("valid");
        fs::create_dir_all(&invalid).unwrap();
        fs::create_dir_all(&valid).unwrap();
        fs::write(
            invalid.join("signedInUser.json"),
            r#"{"accountData":{"sessionToken":"invalid"}}"#,
        )
        .unwrap();
        assert!(matches!(
            read_profiles(vec![invalid.clone()]),
            Err(ProfileError::Read(_))
        ));
        fs::write(
            valid.join("signedInUser.json"),
            format!(
                r#"{{"accountData":{{"sessionToken":"{}","email":"person@example.com"}}}}"#,
                "ab".repeat(32)
            ),
        )
        .unwrap();
        assert!(read_profiles(vec![invalid, valid]).ok().flatten().is_some());
    }
}
