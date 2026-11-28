use semver::Version;

pub fn available() -> Option<(String, String)> {
    let repo = option_env!("FOXHOLE_RELEASE_REPO")?;
    let (owner, name) = repo.split_once('/')?;
    if [owner, name].into_iter().any(|part| {
        part.is_empty()
            || !part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
    }) {
        return None;
    }
    let endpoint = format!("https://api.github.com/repos/{repo}/releases/latest");
    let response = crate::http::get(&endpoint, &[("User-Agent", "Foxhole-desktop")]).ok()?;
    if response.status != 200 {
        return None;
    }
    let release: serde_json::Value = serde_json::from_slice(&response.body).ok()?;
    select_release(
        &release,
        repo,
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH,
    )
}

fn select_release(
    release: &serde_json::Value,
    repo: &str,
    current: &str,
    platform: &str,
    arch: &str,
) -> Option<(String, String)> {
    let tag = release["tag_name"].as_str()?;
    let version = Version::parse(tag.strip_prefix('v')?).ok()?;
    let current = Version::parse(current).ok()?;
    if version <= current || !version.pre.is_empty() {
        return None;
    }
    let extension = match platform {
        "linux" => "deb",
        "windows" => "exe",
        "macos" => "zip",
        _ => return None,
    };
    let expected_asset = format!("foxhole-{platform}-{arch}-{tag}.{extension}");
    if !release["assets"].as_array()?.iter().any(|asset| {
        asset["name"]
            .as_str()
            .is_some_and(|name| name == expected_asset)
    }) {
        return None;
    }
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
        let good = make("v2.0.0", "foxhole-linux-x86_64-v2.0.0.deb");
        assert!(select_release(&good, "owner/repo", "1.0.0", "linux", "x86_64").is_some());
        assert!(select_release(&good, "owner/repo", "2.0.0", "linux", "x86_64").is_none());
        assert!(select_release(&good, "owner/repo", "1.0.0", "linux", "aarch64").is_none());
        assert!(
            select_release(
                &make("v2.0.0", "foxhole-linux-x86_64-v2.0.0.deb.sha256"),
                "owner/repo",
                "1.0.0",
                "linux",
                "x86_64"
            )
            .is_none()
        );
        assert!(
            select_release(
                &make("v2.0.0-beta.1", "foxhole-linux-x86_64-v2.0.0-beta.1.deb"),
                "owner/repo",
                "1.0.0",
                "linux",
                "x86_64"
            )
            .is_none()
        );
    }
}
