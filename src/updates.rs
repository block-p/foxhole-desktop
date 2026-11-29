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
    let release: serde_json::Value = serde_json::from_slice(&response.body).ok()?;
    let platform = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    let extension = match platform {
        "linux" => "deb",
        "windows" => "exe",
        "macos" => "zip",
        _ => return None,
    };
    let prefix = format!("foxray-{platform}-{arch}-v");
    let legacy_prefix = format!("foxhole-{platform}-{arch}-v");
    let suffix = format!(".{extension}");
    let current = Version::parse(env!("CARGO_PKG_VERSION")).ok()?;
    release
        .as_array()?
        .iter()
        .filter(|entry| entry["draft"].as_bool() == Some(false))
        .filter_map(|entry| {
            let asset_version = entry["assets"]
                .as_array()?
                .iter()
                .filter_map(|asset| {
                    let name = asset["name"].as_str()?;
                    let value = name
                        .strip_prefix(&prefix)
                        .or_else(|| name.strip_prefix(&legacy_prefix))?
                        .strip_suffix(&suffix)?;
                    let version = Version::parse(value).ok()?;
                    (version.pre.is_empty() && version > current).then_some(version)
                })
                .max()?;
            let tag = entry["tag_name"].as_str()?;
            if !tag
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-.".contains(&byte))
            {
                return None;
            }
            Some((
                asset_version,
                format!("https://github.com/{repo}/releases/tag/{tag}"),
            ))
        })
        .max_by(|left, right| left.0.cmp(&right.0))
        .map(|(version, url)| (version.to_string(), url))
}

#[cfg(test)]
fn select_release(
    release: &serde_json::Value,
    repo: &str,
    current: &str,
    platform: &str,
    arch: &str,
) -> Option<(String, String)> {
    let tag = release["tag_name"].as_str()?;
    let current = Version::parse(current).ok()?;
    let extension = match platform {
        "linux" => "deb",
        "windows" => "exe",
        "macos" => "zip",
        _ => return None,
    };
    let prefix = format!("foxray-{platform}-{arch}-v");
    let legacy_prefix = format!("foxhole-{platform}-{arch}-v");
    let version = release["assets"]
        .as_array()?
        .iter()
        .filter_map(|asset| {
            let name = asset["name"].as_str()?;
            let value = name
                .strip_prefix(&prefix)
                .or_else(|| name.strip_prefix(&legacy_prefix))?
                .strip_suffix(&format!(".{extension}"))?;
            let version = Version::parse(value).ok()?;
            (version > current && version.pre.is_empty()).then_some(version)
        })
        .max()?;
    Some((
        version.to_string(),
        format!("https://github.com/{repo}/releases/tag/{tag}"),
    ))
}

#[cfg(test)]
mod tests {
    use super::select_release;
    use serde_json::json;

    #[test]
    fn selects_only_new_stable_matching_package() {
        let make = |tag: &str, name: &str| json!({"tag_name":tag,"assets":[{"name":name}]});
        let good = make("v0.1.13", "foxray-linux-x86_64-v2.0.0.deb");
        assert!(select_release(&good, "owner/repo", "1.0.0", "linux", "x86_64").is_some());
        assert!(select_release(&good, "owner/repo", "2.0.0", "linux", "x86_64").is_none());
        assert!(select_release(&good, "owner/repo", "1.0.0", "linux", "aarch64").is_none());
        assert!(
            select_release(
                &make("v0.1.13", "foxray-linux-x86_64-v2.0.0.deb.sha256"),
                "owner/repo",
                "1.0.0",
                "linux",
                "x86_64"
            )
            .is_none()
        );
        assert!(
            select_release(
                &make("v0.1.13", "foxray-linux-x86_64-v2.0.0-beta.1.deb"),
                "owner/repo",
                "1.0.0",
                "linux",
                "x86_64"
            )
            .is_none()
        );
    }
}
