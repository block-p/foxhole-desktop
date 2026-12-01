use crate::network;
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    process::Command,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use tun2proxy::{ArgDns, Args, CancellationToken, ProxyParameters};

const WINTUN_DLL: &[u8] = include_bytes!("../assets/wintun/wintun.dll");
const TUN_GATEWAY: Ipv4Addr = Ipv4Addr::new(172, 31, 255, 1);
const TUN_ADDRESS: Ipv4Addr = Ipv4Addr::new(172, 31, 255, 2);
const TUN_NETMASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 252);

pub struct Tunnel {
    control: Option<TcpStream>,
    name: String,
}

impl Tunnel {
    pub fn start(
        local: SocketAddr,
        upstream: SocketAddr,
        kill_switch: bool,
        bypass: &[cidr::IpCidr],
    ) -> Result<(Self, network::PublicIp), String> {
        if kill_switch {
            return Err("Kill Switch is currently supported on Linux only.".into());
        }
        if !upstream.is_ipv4() {
            return Err("System tunnel needs an IPv4 Mozilla VPN server endpoint.".into());
        }
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .map_err(|error| format!("Could not prepare the elevated tunnel: {error}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|error| format!("Could not prepare the elevated tunnel: {error}"))?;
        let port = listener
            .local_addr()
            .map_err(|error| error.to_string())?
            .port();
        let token = format!("{:032x}", rand::random::<u128>());
        crate::logfile::note("windows tunnel: requesting administrator rights");
        launch_elevated_helper(port, &token)?;

        let deadline = Instant::now() + Duration::from_secs(60);
        let mut control = loop {
            if Instant::now() >= deadline {
                crate::logfile::note("windows tunnel: the elevated helper never connected");
                return Err("Windows tunnel permission request timed out or was cancelled.".into());
            }
            match listener.accept() {
                Ok((stream, _)) => {
                    stream
                        .set_read_timeout(Some(Duration::from_secs(60)))
                        .map_err(|error| error.to_string())?;
                    let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
                    let mut supplied = String::new();
                    if read_limited_line(&mut reader, &mut supplied).is_ok()
                        && supplied.trim() == token
                    {
                        break stream;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(100));
                }
                Err(error) => {
                    return Err(format!("Could not start Windows tunnel helper: {error}"));
                }
            }
        };

        let bypass = bypass.iter().map(ToString::to_string).collect::<Vec<_>>();
        let payload = serde_json::json!({
            "local": local.to_string(),
            "upstream": upstream.to_string(),
            "bypass": bypass,
        });
        writeln!(control, "{payload}").map_err(|error| error.to_string())?;
        control.flush().map_err(|error| error.to_string())?;

        // Read the helper's answer one byte at a time so a slow start cannot lose a
        // partially received line, and every second can check the deadline below.
        let mut stream = control.try_clone().map_err(|e| e.to_string())?;
        stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .map_err(|error| error.to_string())?;
        let started = Instant::now();
        let deadline = Duration::from_secs(240);
        let mut last_status = "preparing the tunnel".to_owned();
        let mut pending: Vec<u8> = Vec::new();
        let mut byte = [0_u8; 1];
        let name = loop {
            match stream.read(&mut byte) {
                Ok(0) => {
                    crate::logfile::note(&format!(
                        "windows tunnel: helper stopped while {last_status}"
                    ));
                    return Err(format!(
                        "Windows system tunnel stopped before it became ready (while {last_status}). Approve the administrator prompt and try again."
                    ));
                }
                Ok(_) if byte[0] != b'\n' => {
                    pending.push(byte[0]);
                    if pending.len() > 16_384 {
                        return Err("Windows system tunnel sent an invalid answer.".into());
                    }
                }
                Ok(_) => {
                    let response = String::from_utf8_lossy(&pending).trim().to_owned();
                    pending.clear();
                    if let Some(step) = response.strip_prefix("STATUS ") {
                        crate::logfile::note(&format!("windows tunnel: {step}"));
                        last_status = step.to_owned();
                        continue;
                    }
                    crate::logfile::note(&format!("windows tunnel: helper answered {response}"));
                    if let Some(name) = response.strip_prefix("READY ") {
                        break name.to_owned();
                    }
                    return Err(response
                        .strip_prefix("ERROR ")
                        .unwrap_or("Windows system tunnel returned an unexpected answer.")
                        .to_owned());
                }
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        || error.kind() == io::ErrorKind::TimedOut =>
                {
                    if started.elapsed() >= deadline {
                        return Err(format!(
                            "Windows system tunnel did not finish starting in time (stuck at: {last_status}). Check the administrator prompt and try again."
                        ));
                    }
                }
                Err(error) => {
                    crate::logfile::note(&format!(
                        "windows tunnel: helper connection failed while {last_status}: {error}"
                    ));
                    return Err(format!(
                        "Windows system tunnel stopped before it became ready (while {last_status}). Approve the administrator prompt and try again."
                    ));
                }
            }
        };
        control
            .set_read_timeout(None)
            .and_then(|_| control.set_nonblocking(true))
            .map_err(|error| error.to_string())?;

        let tunnel = Self {
            control: Some(control),
            name,
        };
        let ip = match verify_public_ip(&tunnel.name) {
            Ok(ip) => ip,
            Err(error) => {
                crate::logfile::note(&format!("windows tunnel: public IP check failed: {error}"));
                drop(tunnel);
                return Err(error);
            }
        };
        Ok((tunnel, ip))
    }

    pub fn interface_name(&self) -> String {
        self.name.clone()
    }

    pub fn wait_for_cleanup(mut self) -> Result<(), String> {
        let Some(control) = self.control.take() else {
            return Ok(());
        };
        control
            .set_nonblocking(false)
            .and_then(|_| control.set_read_timeout(Some(Duration::from_secs(30))))
            .map_err(|error| error.to_string())?;
        control
            .shutdown(std::net::Shutdown::Write)
            .map_err(|error| error.to_string())?;
        let mut reader = BufReader::new(control);
        let mut response = String::new();
        read_limited_line(&mut reader, &mut response)
            .map_err(|_| "Windows tunnel helper did not confirm route cleanup.".to_owned())?;
        if response.trim() == "STOPPED" {
            Ok(())
        } else {
            Err(response
                .strip_prefix("ERROR ")
                .unwrap_or("Windows tunnel cleanup failed.")
                .trim()
                .to_owned())
        }
    }

    pub fn exited(&mut self) -> bool {
        let Some(control) = self.control.as_mut() else {
            return true;
        };
        let mut byte = [0_u8; 1];
        match control.peek(&mut byte) {
            Ok(0) | Ok(_) => true,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => false,
            Err(_) => true,
        }
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        if let Some(control) = self.control.take() {
            let _ = control.shutdown(std::net::Shutdown::Write);
            thread::spawn(move || {
                let _ = control.set_nonblocking(false);
                let _ = control.set_read_timeout(Some(Duration::from_secs(30)));
                let mut response = String::new();
                let _ = read_limited_line(&mut BufReader::new(control), &mut response);
            });
        }
    }
}

pub fn verify_public_ip(_interface: &str) -> Result<network::PublicIp, String> {
    network::public_ip(None)
}

fn launch_elevated_helper(port: u16, token: &str) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_HIDE};

    let exe = std::env::current_exe().map_err(|error| error.to_string())?;
    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let exe: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let params: Vec<u16> = format!("--tun-helper-ipc {port} {token}\0")
        .encode_utf16()
        .collect();
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            exe.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            SW_HIDE,
        )
    };
    if result as isize <= 32 {
        return Err(
            "Windows administrator permission was declined or the helper could not start.".into(),
        );
    }
    Ok(())
}

pub fn helper(args: Vec<String>) -> Result<(), String> {
    if args.len() != 2 {
        return Err("Invalid Windows tunnel helper arguments.".into());
    }
    let port = args[0]
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or("Invalid tunnel control port.")?;
    let token = args[1].clone();
    if token.len() != 32 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("Invalid tunnel control token.".into());
    }

    let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut control = loop {
        match TcpStream::connect_timeout(&endpoint, Duration::from_secs(2)) {
            Ok(stream) => break stream,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(150)),
            Err(_) => return Err("Foxray closed before the tunnel helper connected.".into()),
        }
    };
    control
        .set_read_timeout(Some(Duration::from_secs(60)))
        .map_err(|error| error.to_string())?;
    writeln!(control, "{token}").map_err(|error| error.to_string())?;
    control.flush().map_err(|error| error.to_string())?;

    let mut reader = BufReader::new(control.try_clone().map_err(|error| error.to_string())?);
    let mut payload = String::new();
    read_limited_line(&mut reader, &mut payload)
        .map_err(|_| "Tunnel request was not received.".to_owned())?;
    let request: serde_json::Value =
        serde_json::from_str(&payload).map_err(|_| "Tunnel request was invalid.".to_owned())?;
    let local: SocketAddr = request["local"]
        .as_str()
        .ok_or("Tunnel proxy address was missing.")?
        .parse()
        .map_err(|_| "Tunnel proxy address was invalid.")?;
    let upstream: SocketAddr = request["upstream"]
        .as_str()
        .ok_or("VPN server address was missing.")?
        .parse()
        .map_err(|_| "VPN server address was invalid.")?;
    let mut bypass = Vec::new();
    if let Some(items) = request["bypass"].as_array() {
        for item in items {
            let value = item.as_str().ok_or("Tunnel bypass rule was invalid.")?;
            bypass.push(
                crate::routing::parse_bypass(value)
                    .map_err(|_| "Tunnel bypass rule was invalid.")?,
            );
        }
    }
    if !local.ip().is_loopback()
        || local.port() == 0
        || !upstream.is_ipv4()
        || upstream.port() == 0
        || upstream.ip().is_loopback()
        || upstream.ip().is_unspecified()
    {
        return Err("Tunnel endpoints were not valid.".into());
    }
    if !bypass
        .iter()
        .any(|network| network.contains(&upstream.ip()))
    {
        bypass.push(
            upstream
                .ip()
                .to_string()
                .parse()
                .map_err(|_| "VPN server route was invalid.")?,
        );
    }

    crate::logfile::note(&format!(
        "windows helper: starting for proxy {local} and VPN server {upstream}"
    ));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_helper(&mut control, local, bypass)
    }))
    .unwrap_or_else(|_| {
        Err("Windows tunnel helper stopped unexpectedly while configuring the adapter.".into())
    });
    if let Err(error) = &result {
        crate::logfile::note(&format!("windows helper failed: {error}"));
        let _ = writeln!(control, "ERROR {}", error.replace(['\r', '\n'], " "));
        let _ = control.flush();
    }
    result
}

fn run_helper(
    control: &mut TcpStream,
    local: SocketAddr,
    bypass: Vec<cidr::IpCidr>,
) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?;
    runtime.block_on(async {
        use tproxy_config::TproxyArgs;
        let gateway: IpAddr = TUN_GATEWAY.into();
        let address: IpAddr = TUN_ADDRESS.into();
        let netmask: IpAddr = TUN_NETMASK.into();
        let dll_path = extract_wintun()?;
        send_status(control, "creating the Wintun adapter");
        let name = "Foxray";
        let mut config = tun::Configuration::default();
        config
            .tun_name(name)
            .address(address)
            .destination(gateway)
            .netmask(netmask)
            .mtu(1500)
            .up()
            .platform_config(|platform| {
                platform.device_guid(0x5748_4f4c_4546_4f58_0000_0000_0000_0001);
                platform.wintun_file(dll_path.clone());
            });
        let device = tun::create_as_async(&config)
            .map_err(|error| format!("Could not create the Wintun adapter: {error}"))?;
        let tun_name = tun::AbstractDevice::tun_name(&*device)
            .map_err(|error| format!("Could not read the Wintun adapter name: {error}"))?;
        let routes = TproxyArgs::new()
            .tun_name(&tun_name)
            .tun_ip(address)
            .tun_netmask(netmask)
            .tun_gateway(gateway)
            .tun_dns(gateway)
            .proxy_addr(local)
            .bypass_ips(&bypass)
            .ipv6_default_route(true);
        let proxy = ProxyParameters::try_from(format!("socks5://{local}").as_str())
            .map_err(|error| format!("Could not configure the local proxy: {error}"))?;
        let mut args = Args::default();
        args.proxy = proxy;
        args.tun = Some(tun_name.clone());
        args.ipv6_enabled = true;
        args.dns = ArgDns::Virtual;
        args.dns_addr = gateway;
        args.setup = false;
        args.bypass.clear();

        // A previous helper can leave its default route behind when the process is
        // killed; route add below would then fail with "object already exists".
        send_status(control, "configuring routes and DNS");
        clear_stale_default_route();
        let state = tproxy_config::tproxy_setup(&routes)
            .await
            .map_err(|error| format!("Could not configure Windows routes and DNS: {error}"))?;

        control
            .set_read_timeout(None)
            .map_err(|error| error.to_string())?;
        writeln!(control, "READY {tun_name}").map_err(|error| error.to_string())?;
        control.flush().map_err(|error| error.to_string())?;

        // IPv6 is an optional path. Many Windows systems have it disabled or unbound,
        // and a failure here must not take down an otherwise working IPv4 tunnel.
        // It runs after READY so a slow PowerShell cannot delay the connection.
        let _ = configure_ipv6(&tun_name);

        let stop = CancellationToken::new();
        let thread_stop = stop.clone();
        let mut reader = control.try_clone().map_err(|error| error.to_string())?;
        let (closed_tx, closed_rx) = mpsc::sync_channel(1);
        thread::spawn(move || {
            let mut byte = [0_u8; 1];
            let _ = reader.read(&mut byte);
            thread_stop.cancel();
            let _ = closed_tx.send(());
        });
        let mut proxy = tokio::spawn(tun2proxy::run(device, 1500, args, stop.clone()));
        let result = tokio::select! {
            result = &mut proxy => result.map_err(|error| error.to_string())?.map_err(|error| error.to_string()),
            _ = tokio::task::spawn_blocking(move || { let _ = closed_rx.recv(); }) => {
                stop.cancel();
                proxy.await.map_err(|error| error.to_string())?.map_err(|error| error.to_string())
            }
        };
        let _ = remove_ipv6_default_route(&tun_name);
        let route_cleanup = tproxy_config::tproxy_remove(Some(state)).await.map_err(|error| error.to_string());
        let _ = std::fs::remove_file(&dll_path);
        result?;
        route_cleanup?;
        let _ = writeln!(control, "STOPPED");
        let _ = control.flush();
        Ok(())
    })
}

fn send_status(control: &mut TcpStream, message: &str) {
    let _ = writeln!(control, "STATUS {message}");
    let _ = control.flush();
}

fn run_with_timeout(mut command: Command, timeout: Duration) -> io::Result<std::process::Output> {
    use std::process::Stdio;
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let deadline = Instant::now() + timeout;
    loop {
        if child.try_wait()?.is_some() {
            return child.wait_with_output();
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Windows network command timed out",
            ));
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn clear_stale_default_route() {
    use std::os::windows::process::CommandExt;
    let gateway = TUN_GATEWAY.to_string();
    let mut command = Command::new("route");
    command.creation_flags(0x08000000).args([
        "delete",
        "0.0.0.0",
        "mask",
        "0.0.0.0",
        gateway.as_str(),
    ]);
    let _ = run_with_timeout(command, Duration::from_secs(15));
}

fn configure_ipv6(adapter: &str) -> Result<(), String> {
    let alias = powershell_quote(adapter);
    let script = format!(
        r#"$ErrorActionPreference='Stop'
try {{
  $a = Get-NetAdapter -Name '{alias}' -ErrorAction Stop | Select-Object -First 1
  $v6 = @(Get-NetIPAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue | Where-Object {{ $_.IPAddress -ne '::1' -and $_.IPAddress -notlike 'fe80*' }})
  if ($v6.Count -eq 0) {{ exit 0 }}
  Set-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv6 -InterfaceMetric 1 -ErrorAction Stop
  New-NetRoute -DestinationPrefix '::/0' -InterfaceIndex $a.ifIndex -NextHop '::' -RouteMetric 1 -PolicyStore ActiveStore -ErrorAction Stop | Out-Null
  $r = Get-NetRoute -DestinationPrefix '::/0' -AddressFamily IPv6 -ErrorAction Stop | Sort-Object {{ $_.RouteMetric + $_.InterfaceMetric }} | Select-Object -First 1
  if ($r.InterfaceIndex -ne $a.ifIndex) {{ throw 'IPv6 default route did not select the tunnel adapter.' }}
}} catch {{
  exit 0
}}"#
    );
    run_powershell(&script).map(|_| ())
}

fn remove_ipv6_default_route(adapter: &str) -> Result<(), String> {
    let alias = powershell_quote(adapter);
    let script = format!(
        "$ErrorActionPreference='Stop'; $a=Get-NetAdapter -Name '{alias}' -ErrorAction SilentlyContinue | Select-Object -First 1; if ($a) {{ Remove-NetRoute -DestinationPrefix '::/0' -InterfaceIndex $a.ifIndex -NextHop '::' -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue }}"
    );
    run_powershell(&script)
        .map(|_| ())
        .map_err(|error| format!("Could not restore the IPv6 route: {error}"))
}

fn run_powershell(script: &str) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    let mut command = Command::new("powershell.exe");
    command.creation_flags(0x08000000).args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        script,
    ]);
    let output = run_with_timeout(command, Duration::from_secs(30))
        .map_err(|error| format!("Could not run Windows network configuration: {error}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    } else {
        let message = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        Err(if message.is_empty() {
            String::from_utf8_lossy(&output.stdout).trim().to_owned()
        } else {
            message
        })
    }
}

fn powershell_quote(value: &str) -> String {
    value.replace('\'', "''")
}

fn extract_wintun() -> Result<std::path::PathBuf, String> {
    use std::io::ErrorKind;
    let mut dir = std::env::var_os("ProgramData")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    dir.push("Foxhole");
    std::fs::create_dir_all(&dir).map_err(|error| format!("Could not prepare Wintun: {error}"))?;
    let path = dir.join("wintun-0.14.1.dll");
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
    {
        Ok(mut file) => file
            .write_all(WINTUN_DLL)
            .map_err(|error| format!("Could not unpack Wintun: {error}"))?,
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            let existing =
                std::fs::read(&path).map_err(|error| format!("Could not read Wintun: {error}"))?;
            if existing != WINTUN_DLL {
                return Err(
                    "The installed Wintun file does not match the bundled signed driver.".into(),
                );
            }
        }
        Err(error) => return Err(format!("Could not unpack Wintun: {error}")),
    }
    Ok(path)
}

/// One-shot, script-free diagnostic for Tunnel mode on Windows.
///
/// The GUI build has no console, so this writes a report to
/// `%SystemDrive%\foxray-diag.txt` and opens it in Notepad. It requests
/// administrator rights, starts the real tunnel helper, prints the helper's
/// answer, and inspects routes before and after cleanup.
pub fn diagnose() -> i32 {
    use std::fmt::Write as _;
    use std::path::PathBuf;

    let drive = std::env::var_os("SystemDrive").unwrap_or_else(|| "C:".into());
    let path = PathBuf::from(format!("{}\\foxray-diag.txt", drive.to_string_lossy()));
    let elevated_flag = std::env::args().any(|arg| arg == "--elevated");
    let admin = unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() } != 0;

    let mut report = String::new();
    let _ = writeln!(
        report,
        "Foxray {} Windows tunnel diagnostic",
        env!("CARGO_PKG_VERSION")
    );
    let _ = writeln!(report, "Time: {}", timestamp());
    let _ = writeln!(report, "Administrator: {admin}");

    if !admin && !elevated_flag {
        match launch_self_elevated("--tunnel-diagnose --elevated") {
            Ok(()) => {
                let _ = writeln!(
                    report,
                    "Requesting administrator rights. A new elevated window will write"
                );
                let _ = writeln!(report, "the full report to this file: {}", path.display());
                let _ = std::fs::write(&path, report);
                return 0;
            }
            Err(error) => {
                let _ = writeln!(report, "Could not request administrator rights: {error}");
                let _ = writeln!(
                    report,
                    "Close Foxray, open Terminal (Admin), and run the same command again."
                );
                let _ = std::fs::write(&path, report);
                let _ = Command::new("notepad.exe").arg(&path).spawn();
                return 2;
            }
        }
    }

    if !admin {
        let _ = writeln!(
            report,
            "This report was started without administrator rights, so the tunnel helper"
        );
        let _ = writeln!(
            report,
            "cannot create the Wintun adapter. Results may be incomplete."
        );
    }

    let _ = writeln!(report, "Executable: {:?}", std::env::current_exe());
    for (title, program, args) in [
        ("ipconfig /all", "ipconfig", vec!["/all"]),
        ("route print -4", "route", vec!["print", "-4"]),
        ("route print -6", "route", vec!["print", "-6"]),
    ] {
        let _ = writeln!(report, "\n===== {title} =====");
        match collect(program, &args) {
            Ok(output) => {
                let _ = writeln!(report, "{}", output.trim_end());
            }
            Err(error) => {
                let _ = writeln!(report, "(failed: {error})");
            }
        }
    }

    let _ = writeln!(report, "\n===== Tunnel helper =====");
    match helper_probe(&mut report) {
        Ok(()) => {}
        Err(error) => {
            let _ = writeln!(report, "Probe failed: {error}");
        }
    }

    let _ = writeln!(report, "\n===== route print -4 after cleanup =====");
    match collect("route", &["print", "-4"]) {
        Ok(output) => {
            let _ = writeln!(report, "{}", output.trim_end());
        }
        Err(error) => {
            let _ = writeln!(report, "(failed: {error})");
        }
    }

    let _ = std::fs::write(&path, report);
    let _ = Command::new("notepad.exe").arg(&path).spawn();
    0
}

fn collect(program: &str, args: &[&str]) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    let mut command = Command::new(program);
    command.creation_flags(0x0800_0000).args(args);
    let output =
        run_with_timeout(command, Duration::from_secs(45)).map_err(|error| error.to_string())?;
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    let errors = String::from_utf8_lossy(&output.stderr);
    if !errors.trim().is_empty() {
        text.push_str(&errors);
    }
    Ok(text)
}

fn timestamp() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    format!("{} seconds since epoch", now.as_secs())
}

fn launch_self_elevated(params: &str) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL};

    let exe = std::env::current_exe().map_err(|error| error.to_string())?;
    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let exe: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let params: Vec<u16> = format!("{params}\0").encode_utf16().collect();
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            exe.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if result as isize <= 32 {
        return Err("administrator permission was declined".into());
    }
    Ok(())
}

fn helper_probe(report: &mut String) -> Result<(), String> {
    use std::fmt::Write as _;
    use std::os::windows::process::CommandExt;
    use std::process::Stdio;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|error| format!("could not open a control port: {error}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|error| error.to_string())?;
    let port = listener
        .local_addr()
        .map_err(|error| error.to_string())?
        .port();
    let token = format!("{:032x}", rand::random::<u128>());
    let _ = writeln!(report, "Control port: {port}");

    let exe = std::env::current_exe().map_err(|error| error.to_string())?;
    let mut child = Command::new(&exe)
        .creation_flags(0x0800_0000)
        .args(["--tun-helper-ipc", &port.to_string(), &token])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("could not start the helper: {error}"))?;

    let deadline = Instant::now() + Duration::from_secs(90);
    let control = loop {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = writeln!(
                report,
                "The helper did not connect within 90 seconds. It probably exited early."
            );
            return Ok(());
        }
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if let Ok(Some(status)) = child.try_wait() {
                    let _ = writeln!(
                        report,
                        "The helper exited immediately with status {status}."
                    );
                    return Ok(());
                }
                thread::sleep(Duration::from_millis(100));
            }
            Err(error) => return Err(error.to_string()),
        }
    };
    listener.set_nonblocking(false).ok();

    let _ = writeln!(
        report,
        "The helper connected. Sending the tunnel request..."
    );
    let mut writer = control.try_clone().map_err(|error| error.to_string())?;
    let mut reader = BufReader::new(control.try_clone().map_err(|error| error.to_string())?);

    let mut supplied = String::new();
    read_limited_line(&mut reader, &mut supplied).map_err(|error| error.to_string())?;
    let _ = writeln!(report, "Token accepted: {}", supplied.trim() == token);

    let started = Instant::now();
    writeln!(
        writer,
        "{{\"local\":\"127.0.0.1:1080\",\"upstream\":\"1.1.1.1:443\",\"bypass\":[\"1.1.1.1/32\"]}}"
    )
    .map_err(|error| error.to_string())?;
    writer.flush().map_err(|error| error.to_string())?;

    control
        .set_read_timeout(Some(Duration::from_secs(150)))
        .map_err(|error| error.to_string())?;
    let mut response = String::new();
    let read = loop {
        let mut line = String::new();
        match read_limited_line(&mut reader, &mut line) {
            Ok(()) => {
                let text = line.trim().to_owned();
                if let Some(step) = text.strip_prefix("STATUS ") {
                    let _ = writeln!(report, "Helper status: {step}");
                    continue;
                }
                response = text;
                break Ok(());
            }
            Err(error) => break Err(error),
        }
    };
    let elapsed = started.elapsed();
    let _ = writeln!(
        report,
        "Helper response after {:.1}s: {}",
        elapsed.as_secs_f64(),
        response.trim()
    );
    if let Err(error) = read {
        let _ = writeln!(report, "Reading the response failed: {error}");
    }

    if response.starts_with("READY ") {
        let name = response.trim().trim_start_matches("READY ").to_owned();
        match collect("ipconfig", &["/all"]) {
            Ok(output) => {
                let _ = writeln!(report, "\n===== ipconfig /all while the tunnel is up =====");
                let _ = writeln!(report, "{}", output.trim_end());
            }
            Err(error) => {
                let _ = writeln!(report, "ipconfig failed: {error}");
            }
        }
        let script = format!(
            "Get-DnsClientServerAddress -InterfaceAlias '{name}' | Format-Table InterfaceAlias,AddressFamily,ServerAddresses"
        );
        if let Ok(output) = run_powershell(&script) {
            let _ = writeln!(report, "\n===== DNS on adapter {name} =====");
            let _ = writeln!(report, "{}", output.trim_end());
        }
    }

    let _ = writeln!(
        report,
        "\nClosing the control connection so the helper cleans up..."
    );
    let _ = writer.shutdown(std::net::Shutdown::Write);
    let mut stopped = String::new();
    if read_limited_line(&mut reader, &mut stopped).is_ok() {
        let _ = writeln!(report, "Cleanup response: {}", stopped.trim());
    } else {
        let _ = writeln!(report, "The helper did not confirm cleanup.");
    }

    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let _ = writeln!(report, "Helper exit status: {status}");
                break;
            }
            _ if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = writeln!(report, "Helper did not exit; it was stopped.");
                break;
            }
            _ => thread::sleep(Duration::from_millis(200)),
        }
    }
    Ok(())
}

fn read_limited_line(reader: &mut impl BufRead, output: &mut String) -> io::Result<()> {
    let mut bytes = Vec::new();
    let read = reader.take(16_384).read_until(b'\n', &mut bytes)?;
    if read == 0 || read > 16_384 || !bytes.ends_with(b"\n") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid tunnel control message",
        ));
    }
    *output = String::from_utf8(bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    Ok(())
}
