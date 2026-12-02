use cidr::IpCidr;
use std::{collections::HashSet, fs, io::Write, path::PathBuf, sync::Arc};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Path {
    Direct,
    Block,
    Vpn,
}

#[derive(Clone, Copy)]
pub enum Feature {
    Ads,
    Malware,
    KillSwitch,
}

impl Feature {
    fn directive(self) -> &'static str {
        match self {
            Self::Ads => "shield list ads",
            Self::Malware => "shield list malware",
            Self::KillSwitch => "tun kill-switch",
        }
    }
}

#[derive(Clone, Default)]
pub struct Rules {
    proxy: Vec<(String, Path)>,
    shield: Vec<(String, bool)>,
    shield_lists: Vec<ShieldList>,
    shield_domains: Arc<HashSet<String>>,
    pub kill_switch: bool,
    pub bypass: Vec<IpCidr>,
}

impl Rules {
    pub fn load() -> Result<Self, String> {
        saved()?.load_shield_domains()
    }

    pub fn load_shield_domains(mut self) -> Result<Self, String> {
        let mut domains = HashSet::new();
        for list in &self.shield_lists {
            domains.extend(list.domains()?);
        }
        self.shield_domains = Arc::new(domains);
        Ok(self)
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let mut rules = Self::default();
        for (index, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or_default().trim();
            let invalid = |reason: &str| format!("Routing rules, line {}: {reason}", index + 1);
            if line.is_empty() {
                continue;
            }
            if rules.len() == 128 {
                return Err(invalid("At most 128 rules are supported."));
            }
            let fields: Vec<_> = line.split_ascii_whitespace().collect();
            match fields.as_slice() {
                ["shield", "list", label] => {
                    let list = match *label {
                        "ads" => ShieldList::Ads,
                        "malware" => ShieldList::Malware,
                        _ => return Err(invalid("Shield supports the lists ads and malware.")),
                    };
                    if !rules.shield_lists.contains(&list) {
                        rules.shield_lists.push(list);
                    }
                }
                [
                    kind @ "proxy",
                    action @ ("direct" | "block" | "vpn"),
                    domain,
                ]
                | [kind @ "shield", action @ ("block" | "allow"), domain] => {
                    let domain = domain
                        .strip_suffix('.')
                        .unwrap_or(domain)
                        .to_ascii_lowercase();
                    if domain.len() > 253
                        || domain.parse::<std::net::IpAddr>().is_ok()
                        || !domain.contains('.')
                        || !domain.split('.').all(|label| {
                            !label.is_empty()
                                && label.len() <= 63
                                && !label.starts_with('-')
                                && !label.ends_with('-')
                                && label
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                        })
                    {
                        return Err(invalid("Enter a DNS domain, such as example.org."));
                    }
                    if ["ipwho.is", "api.ipify.org"]
                        .iter()
                        .any(|probe| domain_matches(probe, &domain))
                    {
                        return Err(invalid("That domain matches a reserved VPN IP check."));
                    }
                    let path = match *action {
                        "direct" => Path::Direct,
                        "block" => Path::Block,
                        _ => Path::Vpn,
                    };
                    if *kind == "shield" {
                        rules.shield.push((domain, *action == "block"));
                    } else {
                        rules.proxy.push((domain, path));
                    }
                }
                ["tun", "kill-switch", setting @ ("on" | "off")] => {
                    rules.kill_switch = *setting == "on";
                }
                ["tun", "direct", value] => {
                    let cidr = parse_bypass(value).map_err(|reason| invalid(&reason))?;
                    if rules
                        .bypass
                        .iter()
                        .any(|existing| overlaps(*existing, cidr))
                    {
                        return Err(invalid("Tunnel rules must not overlap."));
                    }
                    rules.bypass.push(cidr);
                }
                _ => {
                    return Err(invalid(
                        "Use proxy direct|block|vpn DOMAIN or tun direct IP/PREFIX.",
                    ));
                }
            }
        }
        Ok(rules)
    }

    pub fn enabled(&self, feature: Feature) -> bool {
        match feature {
            Feature::Ads => self.shield_lists.contains(&ShieldList::Ads),
            Feature::Malware => self.shield_lists.contains(&ShieldList::Malware),
            Feature::KillSwitch => self.kill_switch,
        }
    }

    pub fn len(&self) -> usize {
        self.proxy.len()
            + self.shield.len()
            + self.shield_lists.len()
            + self.bypass.len()
            + usize::from(self.kill_switch)
    }

    pub fn for_tunnel(&self) -> Self {
        Self {
            shield: self.shield.clone(),
            shield_domains: self.shield_domains.clone(),
            ..Self::default()
        }
    }

    pub fn proxy_path(&self, host: &str) -> Path {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let rule = self
            .shield
            .iter()
            .find(|(domain, _)| domain_matches(&host, domain));
        let reserved = matches!(
            host.as_str(),
            "ipwho.is"
                | "api.ipify.org"
                | "vpn.mozilla.org"
                | "api.accounts.firefox.com"
                | "firefox.settings.services.mozilla.com"
        );
        let listed = || {
            let mut name = host.as_str();
            loop {
                if self.shield_domains.contains(name) {
                    return true;
                }
                match name.split_once('.') {
                    Some((_, suffix)) => name = suffix,
                    None => return false,
                }
            }
        };
        if !reserved && rule.map_or_else(listed, |(_, blocked)| *blocked) {
            return Path::Block;
        }
        self.proxy
            .iter()
            .find(|(domain, _)| domain_matches(&host, domain))
            .map_or(Path::Vpn, |(_, path)| *path)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ShieldList {
    Ads,
    Malware,
}

impl ShieldList {
    fn domains(self) -> Result<HashSet<String>, String> {
        use std::time::Duration;
        let (name, file) = match self {
            Self::Ads => ("ads", "pro-onlydomains.txt"),
            Self::Malware => ("malware", "tif.mini-onlydomains.txt"),
        };
        let url =
            format!("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/{file}");
        let cache = config_path()?.with_file_name(format!("shield-{name}.txt"));
        let cached = fs::read_to_string(&cache)
            .ok()
            .map(|data| parse_domain_list(&data))
            .filter(|domains| domains.len() >= 1000);
        let fresh = fs::metadata(&cache)
            .and_then(|meta| meta.modified())
            .ok()
            .and_then(|modified| modified.elapsed().ok())
            .is_some_and(|age| age < Duration::from_secs(86_400));
        if fresh && let Some(domains) = cached {
            return Ok(domains);
        }

        if let Ok(response) = crate::http::get_limited(&url, &[], 16_000_000)
            && (200..300).contains(&response.status)
            && let Ok(text) = String::from_utf8(response.body)
        {
            let domains = parse_domain_list(&text);
            if domains.len() >= 1000 {
                let _ = write_atomic(&cache, text.as_bytes());
                return Ok(domains);
            }
        }
        cached.ok_or_else(|| {
            format!("Shield could not load the {name} list. Check your connection and retry.")
        })
    }
}

fn parse_domain_list(text: &str) -> HashSet<String> {
    text.lines()
        .filter_map(|line| {
            let name = line.trim().trim_end_matches('.');
            (name.len() <= 253
                && name.contains('.')
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
            .then(|| name.to_ascii_lowercase())
        })
        .collect()
}

fn domain_matches(host: &str, domain: &str) -> bool {
    host == domain
        || host
            .strip_suffix(domain)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn overlaps(a: IpCidr, b: IpCidr) -> bool {
    a.contains(&b.first_address()) || b.contains(&a.first_address())
}

pub fn parse_bypass(value: &str) -> Result<IpCidr, String> {
    let cidr: IpCidr = value
        .parse()
        .map_err(|_| "Enter an IP network in CIDR form, such as 192.0.2.0/24.")?;
    let reserved = [
        "172.31.255.0/30",
        "198.18.0.0/15",
        "127.0.0.0/8",
        "::1/128",
        "fdfe:dcba:9876::1/128",
    ];
    if !value.contains('/')
        || cidr.network_length() < 2
        || reserved
            .into_iter()
            .any(|network| overlaps(cidr, network.parse().unwrap()))
    {
        return Err("The network is too broad or overlaps addresses reserved by Foxray.".into());
    }
    Ok(cidr)
}

#[cfg(test)]
mod bypass_serialization_tests {
    use super::*;

    #[test]
    fn host_routes_keep_their_prefix_when_sent_to_the_helper() {
        for value in ["8.8.8.8/32", "2001:4860:4860::8888/128"] {
            let network = parse_bypass(value).unwrap();
            let serialized = format!("{network:#}");
            assert_eq!(parse_bypass(&serialized).unwrap(), network);
            assert!(serialized.contains('/'));
        }
    }
}

pub fn config_dir() -> Result<PathBuf, String> {
    #[cfg(target_os = "windows")]
    let platform_config = std::env::var_os("APPDATA").map(PathBuf::from);
    #[cfg(target_os = "macos")]
    let platform_config = std::env::var_os("HOME")
        .map(|home| PathBuf::from(home).join("Library/Application Support"));
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let platform_config = None;
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or(platform_config)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
        .map(|dir| dir.join("foxhole-rs"))
        .ok_or_else(|| "Could not find the user configuration directory.".into())
}

fn config_path() -> Result<PathBuf, String> {
    Ok(config_dir()?.join("routing.conf"))
}

pub fn read() -> Result<String, String> {
    match fs::read_to_string(config_path()?) {
        Ok(contents) => Ok(contents),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(error) => Err(format!("Could not read routing rules: {error}")),
    }
}

pub fn saved() -> Result<Rules, String> {
    Rules::parse(&read()?)
}

pub fn toggle(feature: Feature) -> Result<Rules, String> {
    let old = read()?;
    let enable = !Rules::parse(&old)?.enabled(feature);
    let directive = feature.directive();
    let mut new = String::new();
    for line in old.lines() {
        let instruction = line
            .split('#')
            .next()
            .unwrap_or_default()
            .split_ascii_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let same = match feature {
            Feature::KillSwitch => {
                instruction == "tun kill-switch on" || instruction == "tun kill-switch off"
            }
            _ => instruction == directive,
        };
        if !same {
            new.push_str(line);
            new.push('\n');
        }
    }
    if enable {
        new.push_str(directive);
        if matches!(feature, Feature::KillSwitch) {
            new.push_str(" on");
        }
        new.push('\n');
    }
    let rules = Rules::parse(&new)?;
    write_atomic(&config_path()?, new.as_bytes())?;
    Ok(rules)
}

fn write_atomic(path: &std::path::Path, contents: &[u8]) -> Result<(), String> {
    fs::create_dir_all(path.parent().unwrap()).map_err(|error| error.to_string())?;
    let temporary = path.with_extension(format!(
        "{}.{}.tmp",
        std::process::id(),
        rand::random::<u64>()
    ));
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temporary)
        .map_err(|error| error.to_string())?;
    let result = file
        .write_all(contents)
        .and_then(|_| fs::rename(&temporary, path));
    if let Err(error) = result {
        let _ = fs::remove_file(temporary);
        return Err(error.to_string());
    }
    Ok(())
}

pub fn save(text: &str) -> Result<Rules, String> {
    if text.len() > 65_536 {
        return Err("Routing rules exceed the 64 KiB limit.".into());
    }
    let rules = Rules::parse(text)?;
    write_atomic(&config_path()?, text.as_bytes())?;
    Ok(rules)
}
