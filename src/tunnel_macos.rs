use crate::{network, routing};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::SocketAddr,
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::Duration,
};
use tun2proxy::{ArgDns, Args, CancellationToken};

pub const HELPER_VERSION: &str = "1";
const HELPER: &str = "/Library/PrivilegedHelperTools/io.github.block-p.foxray.tunnel";
const STATE_DIR: &str = "/var/run/foxray";

#[derive(Serialize, Deserialize)]
struct StartRequest {
    local: SocketAddr,
    upstream: SocketAddr,
    bypass: Vec<String>,
    uid: u32,
}

#[derive(Serialize, Deserialize)]
struct Ipv6RouteState {
    gateway: String,
    interface: String,
    scoped: bool,
    tunnel: String,
    bypass: Vec<String>,
}

pub struct Tunnel {
    stream: Option<UnixStream>,
    interface: String,
}

impl Tunnel {
    pub fn start(
        local: SocketAddr,
        upstream: SocketAddr,
        _kill_switch: bool,
        bypass: &[cidr::IpCidr],
        cancelled: &AtomicBool,
    ) -> Result<(Self, Option<network::PublicIp>), String> {
        if !installed() {
            return Err("Set up the macOS tunnel helper first.".into());
        }
        let dir = routing::config_dir()?;
        fs::create_dir_all(&dir)
            .map_err(|e| format!("Could not prepare tunnel control socket: {e}"))?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
        let socket_path = dir.join(format!("tunnel-{}.sock", std::process::id()));
        let _ = fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path)
            .map_err(|e| format!("Could not create tunnel control socket: {e}"))?;
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let request = StartRequest {
            local,
            upstream,
            bypass: bypass.iter().map(|n| format!("{n:#}")).collect(),
            uid: unsafe { libc::getuid() },
        };
        let payload = serde_json::to_string(&request).map_err(|e| e.to_string())?;
        let launch = format!(
            "TMPDIR={STATE_DIR} /usr/bin/nohup {HELPER} --tun-helper-ipc {} >/dev/null 2>&1 &",
            shell_quote(&socket_path.to_string_lossy())
        );
        crate::system_proxy_macos::run_authorized(&[launch])?;
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        let mut stream = loop {
            if cancelled.load(Ordering::Relaxed) {
                let _ = fs::remove_file(&socket_path);
                return Err("Connection cancelled.".into());
            }
            if std::time::Instant::now() >= deadline {
                let _ = fs::remove_file(&socket_path);
                return Err("macOS tunnel helper did not start in time.".into());
            }
            match listener.accept() {
                Ok((stream, _)) => {
                    if peer_uid(&stream).ok() == Some(0) {
                        break stream;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(100))
                }
                Err(e) => return Err(format!("Could not accept tunnel helper: {e}")),
            }
        };
        let _ = fs::remove_file(&socket_path);
        writeln!(stream, "{payload}").map_err(|e| e.to_string())?;
        stream.flush().map_err(|e| e.to_string())?;
        stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .map_err(|e| e.to_string())?;
        let mut line = String::new();
        BufReader::new(stream.try_clone().map_err(|e| e.to_string())?)
            .read_line(&mut line)
            .map_err(|e| format!("Tunnel helper disconnected: {e}"))?;
        if !line.starts_with("READY ") {
            return Err(line
                .strip_prefix("ERROR ")
                .unwrap_or("macOS could not start the tunnel.")
                .trim()
                .to_owned());
        }
        let interface = line[6..].trim().to_owned();
        if !valid_utun(&interface) {
            return Err("Tunnel helper returned an invalid interface.".into());
        }
        let _ = stream.set_read_timeout(None);
        let tunnel = Self {
            stream: Some(stream),
            interface,
        };
        let ip = network::public_ip(None).ok();
        Ok((tunnel, ip))
    }

    pub fn interface_name(&self) -> String {
        self.interface.clone()
    }

    pub fn wait_for_cleanup(mut self) -> Result<(), String> {
        if let Some(mut stream) = self.stream.take() {
            stream
                .set_read_timeout(Some(Duration::from_secs(15)))
                .map_err(|e| e.to_string())?;
            stream
                .shutdown(std::net::Shutdown::Write)
                .map_err(|e| e.to_string())?;
            let mut response = String::new();
            BufReader::new(stream)
                .read_to_string(&mut response)
                .map_err(|e| format!("Tunnel cleanup did not finish: {e}"))?;
            if response.starts_with("ERROR ") {
                return Err(response.trim().to_owned());
            }
        }
        Ok(())
    }

    pub fn exited(&mut self) -> bool {
        self.stream.as_ref().is_none_or(|s| peer_closed(s))
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        if let Some(stream) = self.stream.take() {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    }
}

pub fn installed() -> bool {
    ["/Library", "/Library/PrivilegedHelperTools", HELPER]
        .iter()
        .all(|p| {
            fs::symlink_metadata(p).is_ok_and(|m| {
                m.uid() == 0
                    && m.permissions().mode() & 0o022 == 0
                    && if *p == HELPER {
                        m.is_file()
                    } else {
                        m.is_dir()
                    }
            })
        })
        && Command::new(HELPER)
            .arg("--tun-helper-version")
            .output()
            .is_ok_and(|o| {
                o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == HELPER_VERSION
            })
}

pub fn install() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let cmd = format!(
        "/usr/bin/install -d -o root -g wheel -m 755 {STATE_DIR} /Library/PrivilegedHelperTools && /usr/bin/install -o root -g wheel -m 755 {} {HELPER}",
        shell_quote(&exe.to_string_lossy())
    );
    crate::system_proxy_macos::run_authorized(&[cmd])?;
    if installed() {
        Ok(())
    } else {
        Err("The macOS tunnel helper could not be installed.".into())
    }
}

pub fn cleanup_stale_session() -> Result<(), String> {
    let state = Path::new(STATE_DIR).join("tproxy_config_restore_state.json");
    if !state.exists() && !ipv6_state_path().exists() {
        return Ok(());
    }
    if !installed() {
        return Err("A previous Mac tunnel needs cleanup, but the Foxray helper is missing. Set up Tunnel mode again to restore network settings.".into());
    }
    let cmd = format!("TMPDIR={STATE_DIR} {HELPER} --tun-helper-cleanup");
    crate::system_proxy_macos::run_authorized(&[cmd])
}

pub fn cleanup_helper() -> Result<(), String> {
    restore_ipv6_route()?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(tproxy_config::tproxy_remove(None))
        .map_err(|e| format!("Could not restore macOS routes and DNS: {e}"))
}

pub fn helper(args: Vec<String>) -> Result<(), String> {
    let socket = args.first().ok_or("Missing tunnel control socket")?;
    let path = PathBuf::from(socket);
    if !path.is_absolute() || !path.to_string_lossy().contains("/foxhole-rs/") {
        return Err("Invalid tunnel control socket path.".into());
    }
    let mut stream =
        UnixStream::connect(&path).map_err(|e| format!("Could not connect to Foxray: {e}"))?;
    let peer = peer_uid(&stream).map_err(|e| format!("Could not verify Foxray process: {e}"))?;
    let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
    let mut line = String::new();
    reader.read_line(&mut line).map_err(|e| e.to_string())?;
    if line.len() > 16_384 {
        return Err("Tunnel request is too large.".into());
    }
    let req: StartRequest =
        serde_json::from_str(&line).map_err(|e| format!("Invalid tunnel request: {e}"))?;
    if req.uid != peer
        || req.local.ip().is_loopback() == false
        || req.local.port() == 0
        || req.upstream.port() == 0
        || req.upstream.ip().is_loopback()
        || req.upstream.ip().is_unspecified()
    {
        return Err("Invalid tunnel endpoints or caller.".into());
    }
    let stop = CancellationToken::new();
    let mut error_stream = stream.try_clone().map_err(|e| e.to_string())?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let result = rt.block_on(async move {
        let tun_address = "10.0.0.2".parse().unwrap();
        let tun_gateway = "10.0.0.1".parse().unwrap();
        let netmask = "255.255.255.0".parse().unwrap();
        let mut config = tun::Configuration::default();
        config
            .address(tun_address)
            .destination(tun_gateway)
            .netmask(netmask)
            .mtu(1500)
            .platform_config(|p| {
                p.enable_routing(false);
            })
            .up();
        let device = tun::create_as_async(&config)
            .map_err(|e| format!("Could not create utun interface: {e}"))?;
        use tun::AbstractDevice;
        let name = device.tun_name().map_err(|e| e.to_string())?;
        if !valid_utun(&name) {
            return Err("macOS returned an invalid utun interface.".into());
        }
        let bypass = req
            .bypass
            .iter()
            .map(|v| v.parse().map_err(|e| format!("Invalid bypass route: {e}")))
            .collect::<Result<Vec<cidr::IpCidr>, String>>()?;
        let bypass_v4 = bypass
            .iter()
            .filter(|network| network.first_address().is_ipv4())
            .copied()
            .collect::<Vec<_>>();
        let bypass_v6 = bypass
            .iter()
            .filter(|network| network.first_address().is_ipv6())
            .map(|network| network.to_string())
            .collect::<Vec<_>>();
        let routes = tproxy_config::TproxyArgs::new()
            .tun_name(&name)
            .tun_ip(tun_address)
            .tun_netmask(netmask)
            .tun_gateway(tun_gateway)
            .tun_dns(tun_gateway)
            .proxy_addr(req.local)
            .bypass_ips(&bypass_v4)
            .ipv6_default_route(true);
        let state = tproxy_config::tproxy_setup(&routes)
            .await
            .map_err(|e| format!("Could not configure macOS routes and DNS: {e}"))?;
        if let Err(error) = configure_ipv6_route(&name, &bypass_v6) {
            let _ = tproxy_config::tproxy_remove(Some(state)).await;
            return Err(error);
        }
        let args = Args {
            proxy: format!("socks5://{}", req.local)
                .as_str()
                .try_into()
                .map_err(|e| format!("Invalid local proxy: {e}"))?,
            dns: ArgDns::Virtual,
            dns_addr: tun_gateway,
            ipv6_enabled: true,
            ..Default::default()
        };
        writeln!(stream, "READY {name}")
            .map_err(|e| format!("Could not report tunnel readiness: {e}"))?;
        stream.flush().map_err(|e| e.to_string())?;
        let monitor = stream.try_clone().map_err(|e| e.to_string())?;
        let stop_rx = stop.clone();
        thread::spawn(move || {
            let mut reader = monitor;
            let mut byte = [0u8; 1];
            loop {
                match reader.read(&mut byte) {
                    Ok(0) | Err(_) => {
                        stop_rx.cancel();
                        break;
                    }
                    Ok(_) => {}
                }
            }
        });
        let result = tokio::spawn(tun2proxy::run(device, 1500, args, stop.clone())).await;
        let ipv6_cleanup = restore_ipv6_route();
        let cleanup = tproxy_config::tproxy_remove(Some(state))
            .await
            .map_err(|e| format!("Could not restore macOS routes and DNS: {e}"));
        ipv6_cleanup?;
        cleanup?;
        result
            .map_err(|e| format!("Tunnel worker failed: {e}"))?
            .map_err(|e| format!("Tunnel worker failed: {e}"))?;
        let _ = writeln!(stream, "STOPPED");
        let _ = stream.flush();
        Ok(())
    });
    if let Err(error) = &result {
        let _ = writeln!(error_stream, "ERROR {error}");
        let _ = error_stream.flush();
    }
    result
}

fn ipv6_state_path() -> PathBuf {
    Path::new(STATE_DIR).join("ipv6-route-state.json")
}

fn route6(args: &[&str]) -> Result<std::process::Output, String> {
    Command::new("/sbin/route")
        .args(args)
        .output()
        .map_err(|e| format!("Could not run macOS route command: {e}"))
}

fn default_ipv6_route() -> Result<(String, String, bool), String> {
    let output = route6(&["-n", "get", "-inet6", "default"])?;
    if !output.status.success() {
        return Err("macOS has no IPv6 default route to protect.".into());
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let gateway = text
        .lines()
        .find_map(|line| line.trim().strip_prefix("gateway:"))
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or("Could not read the current IPv6 gateway.")?
        .to_owned();
    let interface = text
        .lines()
        .find_map(|line| line.trim().strip_prefix("interface:"))
        .map(str::trim)
        .filter(|value| {
            !value.is_empty()
                && value.len() <= 32
                && value.bytes().all(|b| b.is_ascii_alphanumeric())
        })
        .ok_or("Could not read the current IPv6 network interface.")?
        .to_owned();
    let scoped = !text
        .lines()
        .find_map(|line| line.trim().strip_prefix("flags:"))
        .is_some_and(|flags| flags.contains("GLOBAL"));
    Ok((gateway, interface, scoped))
}

fn interface_for_ipv6(destination: &str) -> Option<String> {
    let output = route6(&["-n", "get", "-inet6", destination]).ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    text.lines()
        .find_map(|line| line.trim().strip_prefix("interface:"))
        .map(str::trim)
        .map(str::to_owned)
}

fn configure_ipv6_route(tunnel: &str, bypass: &[String]) -> Result<(), String> {
    if !valid_utun(tunnel) {
        return Err("Refusing to route IPv6 through an invalid utun interface.".into());
    }
    let (gateway, interface, scoped) = default_ipv6_route()?;
    if interface.starts_with("utun") {
        return Err("Another VPN already owns the IPv6 default route.".into());
    }
    let state = Ipv6RouteState {
        gateway,
        interface,
        scoped,
        tunnel: tunnel.to_owned(),
        bypass: bypass.to_vec(),
    };
    let path = ipv6_state_path();
    let bytes = serde_json::to_vec(&state).map_err(|e| e.to_string())?;
    fs::write(&path, bytes)
        .map_err(|e| format!("Could not save IPv6 route recovery state: {e}"))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    let deleted = route6(&["-n", "delete", "-inet6", "default"])?;
    if !deleted.status.success() {
        let _ = fs::remove_file(&path);
        return Err(format!(
            "Could not replace the IPv6 default route: {}",
            String::from_utf8_lossy(&deleted.stderr).trim()
        ));
    }
    let added = route6(&["-n", "add", "-inet6", "default", "-interface", tunnel]);
    if !added.is_ok_and(|output| output.status.success()) {
        let _ = restore_ipv6_route();
        return Err("Could not route IPv6 through the Foxray tunnel.".into());
    }
    for network in bypass {
        let output = route6(&[
            "-n",
            "add",
            "-inet6",
            network,
            &state.gateway,
            "-ifscope",
            &state.interface,
        ])?;
        if !output.status.success() {
            let _ = restore_ipv6_route();
            return Err(format!(
                "Could not add IPv6 bypass route {network}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
    }
    if interface_for_ipv6("2001:4860:4860::8888").as_deref() != Some(tunnel) {
        let _ = restore_ipv6_route();
        return Err("macOS did not route IPv6 through the Foxray tunnel.".into());
    }
    Ok(())
}

fn restore_ipv6_route() -> Result<(), String> {
    let path = ipv6_state_path();
    if !path.exists() {
        return Ok(());
    }
    let bytes =
        fs::read(&path).map_err(|e| format!("Could not read IPv6 route recovery state: {e}"))?;
    let state: Ipv6RouteState = serde_json::from_slice(&bytes)
        .map_err(|e| format!("Invalid IPv6 route recovery state: {e}"))?;
    if !valid_utun(&state.tunnel)
        || state.interface.len() > 32
        || !state.interface.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err("Invalid IPv6 route recovery values.".into());
    }
    let current = interface_for_ipv6("2001:4860:4860::8888");
    if current.as_deref() == Some(state.tunnel.as_str()) || current.is_none() {
        for network in &state.bypass {
            let _ = route6(&[
                "-n",
                "delete",
                "-inet6",
                network,
                &state.gateway,
                "-ifscope",
                &state.interface,
            ]);
        }
        if current.as_deref() == Some(state.tunnel.as_str()) {
            let _ = route6(&[
                "-n",
                "delete",
                "-inet6",
                "default",
                "-interface",
                &state.tunnel,
            ]);
        }
        let mut args = vec!["-n", "add", "-inet6", "default", &state.gateway];
        if state.scoped {
            args.extend(["-ifscope", &state.interface]);
        }
        let restored = route6(&args)?;
        if !restored.status.success() {
            return Err(format!(
                "Could not restore the previous IPv6 route: {}",
                String::from_utf8_lossy(&restored.stderr).trim()
            ));
        }
    }
    fs::remove_file(path).map_err(|e| format!("Could not remove IPv6 route recovery state: {e}"))
}

fn valid_utun(name: &str) -> bool {
    name.strip_prefix("utun")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn peer_uid(stream: &UnixStream) -> std::io::Result<u32> {
    let mut cred: libc::xucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::xucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERCRED,
            &mut cred as *mut _ as *mut _,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(cred.cr_uid)
}

fn peer_closed(stream: &UnixStream) -> bool {
    let mut byte = 0u8;
    let n = unsafe {
        libc::recv(
            stream.as_raw_fd(),
            &mut byte as *mut _ as *mut _,
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    n == 0
        || (n < 0
            && !matches!(
                std::io::Error::last_os_error().kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
            ))
}

use std::os::fd::AsRawFd;
