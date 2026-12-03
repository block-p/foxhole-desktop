//! macOS per-network-service proxy settings, saved and restored through the
//! system's `networksetup` utility. Authorization is requested by macOS once
//! for the complete settings transaction, rather than for each field.

use serde::{Deserialize, Serialize};
use std::{
    fs,
    net::SocketAddr,
    path::PathBuf,
    process::{Command, Output},
};

const MODES: [(&str, &str, &str); 3] = [
    ("SOCKS", "-getsocksfirewallproxy", "-setsocksfirewallproxy"),
    ("HTTP", "-getwebproxy", "-setwebproxy"),
    ("HTTPS", "-getsecurewebproxy", "-setsecurewebproxy"),
];

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct ProxyState {
    enabled: bool,
    server: String,
    port: u16,
    bypass: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ServiceState {
    service: String,
    proxies: [ProxyState; 3],
}

#[derive(Serialize, Deserialize)]
struct Journal {
    endpoint: SocketAddr,
    services: Vec<ServiceState>,
}

fn journal_path() -> Result<PathBuf, String> {
    Ok(crate::routing::config_dir()?.join("macos-proxy-restore.json"))
}

fn output(args: &[&str]) -> Result<Output, String> {
    Command::new("/usr/sbin/networksetup")
        .args(args)
        .output()
        .map_err(|error| format!("Could not run macOS networksetup: {error}"))
}

fn text(args: &[&str]) -> Result<String, String> {
    let result = output(args)?;
    if !result.status.success() {
        return Err(format!(
            "networksetup {} failed: {}",
            args.first().copied().unwrap_or(""),
            String::from_utf8_lossy(&result.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&result.stdout).into_owned())
}

fn services() -> Result<Vec<String>, String> {
    let list = text(&["-listallnetworkservices"])?;
    let mut result = Vec::new();
    for service in list.lines().skip(1).map(str::trim) {
        if service.is_empty() || service.starts_with('*') {
            continue;
        }
        result.push(service.to_owned());
    }
    if result.is_empty() {
        return Err("macOS has no enabled network services to configure.".into());
    }
    Ok(result)
}

fn read_state(service: &str, mode: &str, get: &str) -> Result<ProxyState, String> {
    let data = text(&[get, service])?;
    let mut enabled = None;
    let mut server = String::new();
    let mut port = 0u16;
    let mut bypass = Vec::new();
    let mut in_exceptions = false;
    for line in data.lines() {
        if let Some(value) = line.strip_prefix("Enabled: ") {
            enabled = Some(value.eq_ignore_ascii_case("yes"));
            in_exceptions = false;
        } else if let Some(value) = line.strip_prefix("Server: ") {
            server = value.trim().to_owned();
            in_exceptions = false;
        } else if let Some(value) = line.strip_prefix("Port: ") {
            port = value.trim().parse().unwrap_or(0);
            in_exceptions = false;
        } else if line.starts_with("Exceptions list:") {
            in_exceptions = true;
        } else if in_exceptions {
            let value = line.trim();
            if !value.is_empty() {
                bypass.push(value.to_owned());
            }
        } else if line.starts_with("Authenticated Proxy Enabled:") && line.ends_with("1") {
            return Err(format!(
                "The existing {mode} proxy on ‘{service}’ uses authentication; Foxray will leave it unchanged."
            ));
        }
    }
    Ok(ProxyState {
        enabled: enabled
            .ok_or_else(|| format!("Could not read the {mode} proxy state for ‘{service}’."))?,
        server,
        port,
        bypass,
    })
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn apple_script_command(command: &str) -> String {
    let escaped = command.replace('\\', "\\\\").replace('"', "\\\"");
    format!("do shell script \"{escaped}\" with administrator privileges")
}

pub(crate) fn run_authorized(commands: &[String]) -> Result<(), String> {
    if commands.is_empty() {
        return Ok(());
    }
    let shell = commands.join(" && ");
    let script = apple_script_command(&shell);
    let result = Command::new("/usr/bin/osascript")
        .args(["-e", &script])
        .output()
        .map_err(|error| format!("Could not request macOS administrator authorization: {error}"))?;
    if result.status.success() {
        Ok(())
    } else {
        let detail = String::from_utf8_lossy(&result.stderr).trim().to_owned();
        if detail.contains("(-128)") || detail.to_ascii_lowercase().contains("cancel") {
            Err("Administrator authorization was cancelled. No proxy settings were changed.".into())
        } else {
            Err(format!("macOS could not update the system proxy: {detail}"))
        }
    }
}

fn restore_commands(entries: &[ServiceState]) -> Vec<String> {
    let mut commands = Vec::new();
    for entry in entries {
        for ((_, _, setter), state) in MODES.iter().zip(entry.proxies.iter()) {
            let service = shell_quote(&entry.service);
            commands.push(format!(
                "/usr/sbin/networksetup {setter} {service} {} {}",
                shell_quote(&state.server),
                state.port
            ));
            let mut bypass = vec![
                "/usr/sbin/networksetup".to_owned(),
                "-setproxybypassdomains".to_owned(),
                service.clone(),
            ];
            bypass.extend(state.bypass.iter().map(|domain| shell_quote(domain)));
            if state.bypass.is_empty() {
                bypass.push("Empty".to_owned());
            }
            commands.push(bypass.join(" "));
            let (_, get, _) = MODES
                .iter()
                .find(|(_, _, candidate)| *candidate == *setter)
                .unwrap();
            let state_switch = match *get {
                "-getsocksfirewallproxy" => "-setsocksfirewallproxystate",
                "-getwebproxy" => "-setwebproxystate",
                _ => "-setsecurewebproxystate",
            };
            commands.push(format!(
                "/usr/sbin/networksetup {state_switch} {service} {}",
                if state.enabled { "on" } else { "off" }
            ));
        }
    }
    commands
}

fn restore_mode_commands(service: &ServiceState, index: usize) -> Vec<String> {
    let proxy = &service.proxies[index];
    let network_service = shell_quote(&service.service);
    let mut commands = vec![format!(
        "/usr/sbin/networksetup {} {network_service} {} {}",
        MODES[index].2,
        shell_quote(&proxy.server),
        proxy.port
    )];
    let state_switch = match MODES[index].0 {
        "SOCKS" => "-setsocksfirewallproxystate",
        "HTTP" => "-setwebproxystate",
        _ => "-setsecurewebproxystate",
    };
    commands.push(format!(
        "/usr/sbin/networksetup {state_switch} {network_service} {}",
        if proxy.enabled { "on" } else { "off" }
    ));
    commands
}

fn read_journal() -> Result<Option<Journal>, String> {
    let path = journal_path()?;
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|error| format!("Invalid saved proxy state: {error}"))
}

pub fn restore() -> Result<(), String> {
    let Some(journal) = read_journal()? else {
        return Ok(());
    };
    let mut commands = Vec::new();
    for service in &journal.services {
        let mut expected_bypass = service.proxies[0].bypass.clone();
        for local in ["127.0.0.1", "localhost", "::1"] {
            if !expected_bypass.iter().any(|old| old == local) {
                expected_bypass.push(local.to_owned());
            }
        }
        let mut restore_bypass = false;
        for (index, (_, getter, _)) in MODES.iter().enumerate() {
            let current = read_state(&service.service, MODES[index].0, getter)?;
            if current.bypass == expected_bypass {
                restore_bypass = true;
            }
            if current.enabled
                && current.server == journal.endpoint.ip().to_string()
                && current.port == journal.endpoint.port()
            {
                commands.extend(restore_mode_commands(service, index));
            }
        }
        if restore_bypass {
            let mut bypass = vec![
                "/usr/sbin/networksetup".to_owned(),
                "-setproxybypassdomains".to_owned(),
                shell_quote(&service.service),
            ];
            bypass.extend(
                service.proxies[0]
                    .bypass
                    .iter()
                    .map(|domain| shell_quote(domain)),
            );
            if service.proxies[0].bypass.is_empty() {
                bypass.push("Empty".to_owned());
            }
            commands.push(bypass.join(" "));
        }
    }
    if !commands.is_empty() {
        run_authorized(&commands)?;
    }
    fs::remove_file(journal_path()?).map_err(|error| error.to_string())
}

fn rollback(entries: &[ServiceState]) -> Result<(), String> {
    run_authorized(&restore_commands(entries))?;
    fs::remove_file(journal_path()?).map_err(|error| error.to_string())
}

pub struct SystemProxy;

impl SystemProxy {
    pub fn enable(address: SocketAddr) -> Result<Self, String> {
        let address = SocketAddr::new(
            match address.ip() {
                std::net::IpAddr::V4(ip) if ip.is_unspecified() => {
                    std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                }
                std::net::IpAddr::V6(ip) if ip.is_unspecified() => {
                    std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
                }
                ip => ip,
            },
            address.port(),
        );
        restore()?;
        let mut entries = Vec::new();
        for service in services()? {
            let proxies = [
                read_state(&service, "SOCKS", MODES[0].1)?,
                read_state(&service, "HTTP", MODES[1].1)?,
                read_state(&service, "HTTPS", MODES[2].1)?,
            ];
            entries.push(ServiceState { service, proxies });
        }
        let path = journal_path()?;
        fs::create_dir_all(path.parent().ok_or("Invalid Foxray settings directory")?)
            .map_err(|error| error.to_string())?;
        fs::write(
            &path,
            serde_json::to_vec(&Journal {
                endpoint: address,
                services: entries.clone(),
            })
            .map_err(|error| error.to_string())?,
        )
        .map_err(|error| error.to_string())?;

        let mut service_commands = Vec::new();
        for entry in &entries {
            let name = shell_quote(&entry.service);
            for (_, _, setter) in &MODES {
                service_commands.push(format!(
                    "/usr/sbin/networksetup {setter} {name} {} {}",
                    shell_quote(&address.ip().to_string()),
                    address.port()
                ));
            }
            let mut bypass = vec![
                "/usr/sbin/networksetup".to_owned(),
                "-setproxybypassdomains".to_owned(),
                name.clone(),
            ];
            bypass.extend(
                entry.proxies[0]
                    .bypass
                    .iter()
                    .map(|domain| shell_quote(domain)),
            );
            for local in ["127.0.0.1", "localhost", "::1"] {
                if !entry.proxies[0].bypass.iter().any(|old| old == local) {
                    bypass.push(shell_quote(local));
                }
            }
            service_commands.push(bypass.join(" "));
            for (mode, _, _) in &MODES {
                let switch = match *mode {
                    "SOCKS" => "-setsocksfirewallproxystate",
                    "HTTP" => "-setwebproxystate",
                    _ => "-setsecurewebproxystate",
                };
                service_commands.push(format!("/usr/sbin/networksetup {switch} {name} on"));
            }
        }
        if let Err(error) = run_authorized(&service_commands) {
            let rollback_result = rollback(&entries);
            return Err(match rollback_result {
                Ok(()) => error,
                Err(rollback_error) => format!(
                    "{error}; restoring previous proxy settings also failed: {rollback_error}"
                ),
            });
        }
        Ok(Self)
    }

    pub fn disable(self) -> Result<(), String> {
        restore()
    }
}

impl Drop for SystemProxy {
    fn drop(&mut self) {
        let _ = restore();
    }
}

pub fn preference() -> bool {
    crate::routing::config_dir()
        .ok()
        .and_then(|dir| fs::read_to_string(dir.join("macos-system-proxy-enabled")).ok())
        .is_some_and(|value| value.trim() == "1")
}

pub fn save_preference(enabled: bool) -> Result<(), String> {
    let dir = crate::routing::config_dir()?;
    fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
    fs::write(
        dir.join("macos-system-proxy-enabled"),
        if enabled { "1" } else { "0" },
    )
    .map_err(|error| error.to_string())
}
