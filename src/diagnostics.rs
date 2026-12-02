fn classify(error: &str) -> (&'static str, Option<u32>) {
    let lower = error.to_ascii_lowercase();
    let stage = if lower.contains("administrator")
        || lower.contains("permission request")
        || lower.contains("uac")
    {
        "permission"
    } else if lower.contains("wintun") || lower.contains("adapter") || lower.contains("driver") {
        "adapter"
    } else if lower.contains("dns") {
        "dns"
    } else if lower.contains("firewall") || lower.contains("kill switch") {
        "firewall"
    } else if lower.contains("route") {
        "route"
    } else if lower.contains("tls") || lower.contains("certificate") {
        "tls"
    } else if lower.contains("mozilla") || lower.contains("sign-in") {
        "mozilla"
    } else if lower.contains("proxy") {
        "proxy"
    } else {
        "connection"
    };
    let code = ["os error ", "http "].into_iter().find_map(|prefix| {
        lower.split_once(prefix).and_then(|(_, rest)| {
            let digits: String = rest
                .chars()
                .take_while(char::is_ascii_digit)
                .take(10)
                .collect();
            digits.parse::<u32>().ok()
        })
    });
    (stage, code)
}

#[cfg(target_os = "windows")]
pub fn record(error: &str) {
    use std::{
        fs,
        io::Write,
        time::{SystemTime, UNIX_EPOCH},
    };
    let Ok(dir) = crate::routing::config_dir() else {
        return;
    };
    if fs::create_dir_all(&dir).is_err() {
        return;
    }
    let path = dir.join("windows-connection.log");
    if fs::metadata(&path).is_ok_and(|metadata| metadata.len() > 65_536) {
        let _ = fs::remove_file(&path);
    }
    let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(path) else {
        return;
    };
    let (stage, code) = classify(error);
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs());
    let _ = writeln!(
        file,
        "{time} stage={stage} code={}",
        code.map_or_else(|| "unknown".to_owned(), |value| value.to_string())
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_fixed_stage_and_numeric_code_are_retained() {
        assert_eq!(
            classify("TLS failed for private.example (os error 5)"),
            ("tls", Some(5))
        );
        assert_eq!(
            classify("Mozilla refused the token HTTP 401"),
            ("mozilla", Some(401))
        );
        assert_eq!(
            classify("secret token and private.example"),
            ("connection", None)
        );
    }
}
