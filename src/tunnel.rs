use crate::network;
use std::{
    fs,
    io::{self, BufRead},
    net::{IpAddr, SocketAddr},
    os::unix::fs::{MetadataExt, PermissionsExt},
    process::{Child, ChildStdin, Command, Stdio},
    thread,
    time::Duration,
};
use tun2proxy::{ArgDns, Args, CancellationToken};

const HELPER: &str = "/usr/local/libexec/foxhole-rs";
const IP: &str = "/usr/sbin/ip";

pub struct Tunnel {
    child: Option<Child>,
    control: Option<ChildStdin>,
    name: String,
}

impl Tunnel {
    pub fn start(
        local: SocketAddr,
        upstream: SocketAddr,
        kill_switch: bool,
        bypass: &[cidr::IpCidr],
    ) -> Result<(Self, Option<network::PublicIp>), String> {
        if !installed() {
            return Err("Install the system tunnel helper or choose Proxy only.".into());
        }
        for address in ["1.1.1.1", "2606:4700:4700::1111"] {
            if let Some(device) = route_device(address)
                && is_tunnel(&device)
            {
                return Err(format!(
                    "Another tunnel is routing traffic ({device}). Disconnect it before starting Foxray's system tunnel."
                ));
            }
        }
        let name = format!("fxtun{}", std::process::id());
        let mut child = Command::new("/usr/bin/pkexec")
            .args([
                HELPER,
                "--tun-helper",
                &name,
                &local.to_string(),
                &upstream.to_string(),
            ])
            .args(kill_switch.then_some("--kill-switch"))
            .args(bypass.iter().map(|network| format!("{network:#}")))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("Could not open system permission prompt: {e}"))?;
        let control = child.stdin.take();
        let mut stdout = io::BufReader::new(child.stdout.take().unwrap());
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        thread::spawn(move || {
            let mut line = String::new();
            let _ = stdout.read_line(&mut line);
            let _ = tx.send(line);
        });
        let tunnel = Self {
            child: Some(child),
            control,
            name: name.clone(),
        };
        let reply = rx
            .recv_timeout(Duration::from_secs(45))
            .map_err(|_| "System tunnel startup timed out.")?;
        if reply.trim() != "READY" {
            return Err(reply
                .strip_prefix("ERROR ")
                .map(str::trim)
                .filter(|message| !message.is_empty())
                .unwrap_or("System tunnel did not start. Check the permission prompt.")
                .into());
        }
        if !["1.1.1.1", "8.8.8.8", "208.67.222.222", "9.9.9.9"]
            .iter()
            .any(|target| route_via(target, &name))
            || ![
                "2606:4700:4700::1111",
                "2001:4860:4860::8888",
                "2620:fe::fe",
            ]
            .iter()
            .any(|target| route_via(target, &name))
        {
            return Err("The system did not route both IPv4 and IPv6 through Foxray.".into());
        }
        let ip = match verify_public_ip(&name) {
            Ok(ip) => Some(ip),
            Err(_)
                if ["example.com", "www.mozilla.org"]
                    .into_iter()
                    .any(|host| https_reachable(&name, host)) =>
            {
                None
            }
            Err(error) => return Err(error),
        };
        Ok((tunnel, ip))
    }

    pub fn interface_name(&self) -> String {
        self.name.clone()
    }

    pub fn wait_for_cleanup(mut self) -> Result<(), String> {
        self.control.take();
        if let Some(mut child) = self.child.take() {
            let status = child.wait().map_err(|e| e.to_string())?;
            if !status.success() {
                return Err("The system tunnel helper reported a cleanup error.".into());
            }
        }
        Ok(())
    }

    pub fn exited(&mut self) -> bool {
        self.child
            .as_mut()
            .is_none_or(|child| !matches!(child.try_wait(), Ok(None)))
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.control.take();
        if let Some(mut child) = self.child.take() {
            // Keep the UI responsive while the helper restores DNS and routes.
            thread::spawn(move || {
                let _ = child.wait();
            });
        }
    }
}

pub fn installed() -> bool {
    ["/usr", "/usr/local", "/usr/local/libexec", HELPER]
        .into_iter()
        .all(|path| {
            fs::symlink_metadata(path).is_ok_and(|meta| {
                meta.uid() == 0
                    && meta.permissions().mode() & 0o022 == 0
                    && if path == HELPER {
                        meta.is_file()
                    } else {
                        meta.is_dir()
                    }
            })
        })
        && Command::new(HELPER)
            .arg("--tun-helper-version")
            .output()
            .is_ok_and(|out| out.status.success() && out.stdout == b"3\n")
}

pub fn install() -> Result<(), String> {
    let running_copy = format!("/proc/{}/exe", std::process::id());
    let result = Command::new("/usr/bin/pkexec")
        .args([
            "/usr/bin/install",
            "-D",
            "-T",
            "-o",
            "root",
            "-g",
            "root",
            "-m",
            "0755",
            &running_copy,
            HELPER,
        ])
        .status()
        .map_err(|error| format!("Could not start helper installer: {error}"))?;
    if result.success() && installed() {
        Ok(())
    } else {
        Err("Helper installation failed or was cancelled.".into())
    }
}

fn ip_json(args: &[&str]) -> Option<serde_json::Value> {
    let out = Command::new(IP).arg("-j").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    serde_json::from_slice(&out.stdout).ok()
}

fn https_reachable(interface: &str, host: &str) -> bool {
    use std::net::ToSocketAddrs;
    (host, 443).to_socket_addrs().is_ok_and(|mut addresses| {
        addresses.any(|address| {
            route_via(&address.ip().to_string(), interface)
                && crate::http::get_at(&format!("https://{host}/"), address)
                    .is_ok_and(|response| (200..400).contains(&response.status))
        })
    })
}

pub fn verify_public_ip(interface: &str) -> Result<network::PublicIp, String> {
    use std::net::ToSocketAddrs;
    let addresses = ("api.ipify.org", 443)
        .to_socket_addrs()
        .map_err(|error| format!("Could not resolve the IP check service: {error}"))?;
    let mut verified = None;
    for address in addresses {
        if !route_via(&address.ip().to_string(), interface) {
            continue;
        }
        if let Ok(response) = crate::http::get_at("https://api.ipify.org/", address)
            && (200..300).contains(&response.status)
            && let Ok(body) = std::str::from_utf8(&response.body)
            && let Ok(address) = body.trim().parse()
        {
            verified = Some(network::PublicIp {
                address,
                place: String::new(),
                network: String::new(),
            });
            break;
        }
    }
    verified
        .ok_or_else(|| "Could not verify the system tunnel route to the IP check service.".into())
}

fn route_device(destination: &str) -> Option<String> {
    ip_json(&["route", "get", destination])?[0]["dev"]
        .as_str()
        .map(str::to_owned)
}

fn route_via(destination: &str, interface: &str) -> bool {
    route_device(destination).as_deref() == Some(interface)
}

fn is_tunnel(device: &str) -> bool {
    ip_json(&["-d", "link", "show", "dev", device])
        .and_then(|links| {
            links[0]["linkinfo"]["info_kind"]
                .as_str()
                .map(str::to_owned)
        })
        .is_some_and(|kind| matches!(kind.as_str(), "tun" | "wireguard" | "xfrm" | "ppp"))
        || device.starts_with("fxtun")
}

pub fn helper(args: Vec<String>) -> Result<(), Box<dyn std::error::Error>> {
    use tproxy_config::TproxyArgs;
    let gateway = "172.31.255.1".parse::<IpAddr>()?;
    let address = "172.31.255.2".parse::<IpAddr>()?;
    let netmask = "255.255.255.252".parse::<IpAddr>()?;
    if !(3..=132).contains(&args.len())
        || !args[0].strip_prefix("fxtun").is_some_and(|s| {
            !s.is_empty() && s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit())
        })
    {
        return Err("Invalid tunnel arguments.".into());
    }
    let name = &args[0];
    for address in ["1.1.1.1", "2606:4700:4700::1111"] {
        if let Some(device) = route_device(address)
            && is_tunnel(&device)
        {
            return Err(format!("Another tunnel is routing traffic ({device}).").into());
        }
    }
    let local: SocketAddr = args[1].parse()?;
    let peer: SocketAddr = args[2].parse()?;
    let upstream = peer.ip();
    if peer.port() == 0 {
        return Err("Invalid VPN port.".into());
    }
    let kill_switch = args.get(3).is_some_and(|arg| arg == "--kill-switch");
    if local.ip() != IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        || local.port() < 1024
        || upstream.is_loopback()
        || upstream.is_unspecified()
    {
        return Err("Invalid tunnel endpoints.".into());
    }
    let mut networks = Vec::new();
    for rule in &args[3 + usize::from(kill_switch)..] {
        networks.push(crate::routing::parse_bypass(rule)?);
    }
    let expected = networks
        .iter()
        .map(|network| {
            let destination = network.first_address().to_string();
            let device = route_device(&destination)
                .ok_or_else(|| format!("No existing route for bypass network {network}."))?;
            Ok((destination, device))
        })
        .collect::<Result<Vec<_>, String>>()?;
    // Skip the peer host route when an explicit network already covers it.
    let mut bypass = networks.clone();
    if !networks.iter().any(|network| network.contains(&upstream)) {
        bypass.push(upstream.to_string().parse()?);
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    rt.block_on(async {
        let stop = CancellationToken::new();
        let stdin_stop = stop.clone();
        thread::spawn(move || {
            let _ = io::stdin().lock().fill_buf();
            stdin_stop.cancel();
        });
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let stop_signal = stop.clone();
        tokio::spawn(async move {
            tokio::select! { _ = terminate.recv() => {}, _ = tokio::signal::ctrl_c() => {} }
            stop_signal.cancel();
        });
        let mut config = tun::Configuration::default();
        config
            .tun_name(name)
            .address(address)
            .destination(gateway)
            .netmask(netmask)
            .mtu(1500)
            .up();
        let device = tun::create_as_async(&config)?;
        let routes = TproxyArgs::new()
            .tun_name(name)
            .tun_ip(address)
            .tun_netmask(netmask)
            .tun_gateway(gateway)
            .tun_dns(gateway)
            .proxy_addr(local)
            .bypass_ips(&bypass)
            .ipv6_default_route(true);
        let args = Args {
            proxy: format!("socks5://{local}").as_str().try_into()?,
            dns: ArgDns::Virtual,
            dns_addr: gateway,
            ipv6_enabled: true,
            ..Default::default()
        };
        if stop.is_cancelled() {
            return Ok(());
        }
        let firewall = if kill_switch {
            Some(crate::firewall::KillSwitch::install(name, peer, &networks)?)
        } else {
            None
        };
        let state = match tproxy_config::tproxy_setup(&routes).await {
            Ok(state) => state,
            Err(error) => {
                if let Some(firewall) = firewall {
                    firewall.remove()?;
                }
                return Err(error.into());
            }
        };
        for (destination, device) in expected {
            if !route_via(&destination, &device) {
                tproxy_config::tproxy_remove(Some(state)).await?;
                if let Some(firewall) = firewall {
                    firewall.remove()?;
                }
                return Err(format!("Could not apply bypass route for {destination}.").into());
            }
        }
        if !stop.is_cancelled() {
            use io::Write;
            let mut stdout = io::stdout().lock();
            let _ = writeln!(stdout, "READY");
            let _ = stdout.flush();
        }
        let result = tokio::spawn(tun2proxy::run(device, 1500, args, stop.clone())).await;
        if kill_switch && !stop.is_cancelled() {
            // Keep the egress guard in place until the app explicitly disconnects.
            stop.cancelled().await;
        }
        tproxy_config::tproxy_remove(Some(state)).await?;
        if let Some(firewall) = firewall {
            firewall.remove()?;
        }
        result??;
        Ok(())
    })
}
