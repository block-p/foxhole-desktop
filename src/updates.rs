use semver::Version;

pub fn available() -> Option<(String, String)> {
    let repo = option_env!("FOXRAY_RELEASE_REPO")?;
    let (owner, name) = repo.split_once('/')?;
    if [owner, name].into_iter().any(|part| {
        part.is_empty()
            || !part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
    }) {
        return None;
    }
    let endpoint = format!("https://api.github.com/repos/{repo}/releases?per_page=100");
    let response = crate::http::get(&endpoint, &[("User-Agent", "Foxray-desktop")]).ok()?;
    if response.status != 200 {
        return None;
    }
    let releases: serde_json::Value = serde_json::from_slice(&response.body).ok()?;
    let current = Version::parse(env!("CARGO_PKG_VERSION")).ok()?;
    let platform = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    releases
        .as_array()?
        .iter()
        .filter(|entry| entry["draft"].as_bool() == Some(false))
        .filter_map(|entry| select_release(entry, &repo, &current, platform, arch))
        .max_by(|left, right| left.0.cmp(&right.0))
        .map(|(version, url)| (version.to_string(), url))
}

fn select_release(
    release: &serde_json::Value,
    repo: &str,
    current: &Version,
    platform: &str,
    arch: &str,
) -> Option<(Version, String)> {
    let tag = release["tag_name"].as_str()?;
    let mut best: Option<(Version, bool, String)> = None;
    for asset in release["assets"].as_array()? {
        let Some(name) = asset["name"].as_str() else {
            continue;
        };
        let Some((version, setup)) = asset_version(name, platform, arch) else {
            continue;
        };
        if !version.pre.is_empty() || version <= *current {
            continue;
        }
        let url = asset["browser_download_url"]
            .as_str()
            .filter(|url| url.starts_with("https://github.com/"))
            .map(str::to_owned)
            .unwrap_or_else(|| format!("https://github.com/{repo}/releases/tag/{tag}"));
        let better = match &best {
            None => true,
            Some((best_version, best_setup, _)) => {
                version > *best_version || (version == *best_version && setup && !*best_setup)
            }
        };
        if better {
            best = Some((version, setup, url));
        }
    }
    best.map(|(version, _, url)| (version, url))
}

fn asset_version(name: &str, platform: &str, arch: &str) -> Option<(Version, bool)> {
    let prefix = format!("foxray-{platform}-{arch}-v");
    let legacy_prefix = format!("foxhole-{platform}-{arch}-v");
    let rest = name
        .strip_prefix(&prefix)
        .or_else(|| name.strip_prefix(&legacy_prefix))?;
    let (version, setup) = match platform {
        "windows" => {
            let rest = rest.strip_suffix(".exe")?;
            match rest.strip_suffix("-setup") {
                Some(value) => (value, true),
                None => (rest, false),
            }
        }
        "linux" => (rest.strip_suffix(".deb")?, false),
        "macos" => (rest.strip_suffix(".zip")?, false),
        _ => return None,
    };
    Some((Version::parse(version).ok()?, setup))
}

#[cfg(test)]
mod tests {
    use super::select_release;
    use semver::Version;
    use serde_json::json;

    fn version(value: &str) -> Version {
        Version::parse(value).unwrap()
    }

    #[test]
    fn selects_only_new_stable_matching_package() {
        let make = |tag: &str, name: &str| {
            json!({
                "tag_name": tag,
                "assets": [{
                    "name": name,
                    "browser_download_url": format!("https://github.com/owner/repo/releases/download/{tag}/{name}")
                }]
            })
        };
        let good = make("v0.1.13", "foxray-linux-x86_64-v2.0.0.deb");
        assert!(
            select_release(&good, "owner/repo", &version("1.0.0"), "linux", "x86_64").is_some()
        );
        assert!(
            select_release(&good, "owner/repo", &version("2.0.0"), "linux", "x86_64").is_none()
        );
        assert!(
            select_release(&good, "owner/repo", &version("1.0.0"), "linux", "aarch64").is_none()
        );
        assert!(
            select_release(
                &make("v0.1.13", "foxray-linux-x86_64-v2.0.0.deb.sha256"),
                "owner/repo",
                &version("1.0.0"),
                "linux",
                "x86_64"
            )
            .is_none()
        );
        assert!(
            select_release(
                &make("v0.1.13", "foxray-linux-x86_64-v2.0.0-beta.1.deb"),
                "owner/repo",
                &version("1.0.0"),
                "linux",
                "x86_64"
            )
            .is_none()
        );
    }

    #[test]
    fn prefers_the_windows_installer_over_the_portable_build() {
        let release = json!({
            "tag_name": "v0.1.4",
            "assets": [
                {
                    "name": "foxray-windows-x86_64-v0.1.4.exe",
                    "browser_download_url": "https://github.com/owner/repo/releases/download/v0.1.4/foxray-windows-x86_64-v0.1.4.exe"
                },
                {
                    "name": "foxray-windows-x86_64-v0.1.4-setup.exe",
                    "browser_download_url": "https://github.com/owner/repo/releases/download/v0.1.4/foxray-windows-x86_64-v0.1.4-setup.exe"
                }
            ]
        });
        let (selected, url) = select_release(
            &release,
            "owner/repo",
            &version("0.1.3"),
            "windows",
            "x86_64",
        )
        .unwrap();
        assert_eq!(selected, version("0.1.4"));
        assert!(url.ends_with("foxray-windows-x86_64-v0.1.4-setup.exe"));
    }

    #[test]
    fn falls_back_to_the_portable_windows_build() {
        let release = json!({
            "tag_name": "v0.1.4",
            "assets": [{
                "name": "foxray-windows-x86_64-v0.1.4.exe",
                "browser_download_url": "https://github.com/owner/repo/releases/download/v0.1.4/foxray-windows-x86_64-v0.1.4.exe"
            }]
        });
        let (_, url) = select_release(
            &release,
            "owner/repo",
            &version("0.1.3"),
            "windows",
            "x86_64",
        )
        .unwrap();
        assert!(url.ends_with("foxray-windows-x86_64-v0.1.4.exe"));
    }

    #[test]
    fn ignores_packages_from_other_platforms() {
        let release = json!({
            "tag_name": "v0.1.4",
            "assets": [{
                "name": "foxray-linux-x86_64-v0.1.4.deb",
                "browser_download_url": "https://github.com/owner/repo/releases/download/v0.1.4/foxray-linux-x86_64-v0.1.4.deb"
            }]
        });
        assert!(
            select_release(
                &release,
                "owner/repo",
                &version("0.1.3"),
                "windows",
                "x86_64"
            )
            .is_none()
        );
    }
}
