use crate::network;
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    process::Command,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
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
        firewall_bypass: &[cidr::IpCidr],
        vpn_endpoints: &[SocketAddr],
        cancelled: &AtomicBool,
    ) -> Result<(Self, network::PublicIp), String> {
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
        let launch_token = token.clone();
        let (launch_tx, launch_rx) = mpsc::sync_channel(1);
        thread::spawn(move || {
            let _ = launch_tx.send(launch_elevated_helper(port, &launch_token));
        });

        let deadline = Instant::now() + Duration::from_secs(60);
        let mut expected_pid = None;
        let mut control = loop {
            if cancelled.load(Ordering::Relaxed) {
                return Err("Connection cancelled.".into());
            }
            if expected_pid.is_none() {
                match launch_rx.try_recv() {
                    Ok(Ok(pid)) => expected_pid = Some(pid),
                    Ok(Err(error)) => return Err(error),
                    Err(mpsc::TryRecvError::Empty) => {},
                    Err(mpsc::TryRecvError::Disconnected) => return Err("Could not start the Windows tunnel helper.".into()),
                }
            }
            if Instant::now() >= deadline {
                crate::logfile::note("windows tunnel: the elevated helper never connected");
                return Err("Windows tunnel permission request timed out or was cancelled.".into());
            }
            match listener.accept() {
                Ok((stream, _)) => {
                    stream
                        .set_read_timeout(Some(Duration::from_secs(1)))
                        .map_err(|error| error.to_string())?;
                    let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
                    let mut supplied = String::new();
                    if read_limited_line(&mut reader, &mut supplied).is_ok() && supplied.trim() == token {
                        if expected_pid.is_none() {
                            expected_pid = Some(launch_rx.recv_timeout(Duration::from_secs(5))
                                .map_err(|_| "Could not identify the Windows tunnel helper.")??);
                        }
                        if peer_process_id(&stream) == expected_pid {
                            break stream;
                        }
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

        let bypass = bypass.iter().map(|network| format!("{network:#}")).collect::<Vec<_>>();
        let payload = serde_json::json!({
            "local": local.to_string(),
            "upstream": upstream.to_string(),
            "bypass": bypass,
            "kill_switch": kill_switch,
            "firewall_bypass": firewall_bypass.iter().map(|network| format!("{network:#}")).collect::<Vec<_>>(),
            "vpn_endpoints": vpn_endpoints.iter().map(ToString::to_string).collect::<Vec<_>>(),
        });
        writeln!(control, "{payload}").map_err(|error| error.to_string())?;
        control.flush().map_err(|error| error.to_string())?;

        control
            .set_read_timeout(Some(Duration::from_millis(250)))
            .map_err(|e| e.to_string())?;
        let mut response = Vec::new();
        while !response.ends_with(b"\n") {
            if cancelled.load(Ordering::Relaxed) {
                return Err("Connection cancelled.".into());
            }
            if Instant::now() >= deadline || response.len() >= 16_384 {
                return Err(
                    "Windows system tunnel did not respond. Check the administrator prompt.".into(),
                );
            }
            let mut byte = [0u8; 1];
            match control.read(&mut byte) {
                Ok(0) => return Err("Windows system tunnel stopped during startup.".into()),
                Ok(_) => response.push(byte[0]),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {}
                Err(error) => return Err(format!("Windows system tunnel failed: {error}")),
            }
        }
        let response =
            String::from_utf8(response).map_err(|_| "Invalid Windows tunnel response.")?;
        let response = response.trim();
        let name = response
            .strip_prefix("READY ")
            .ok_or_else(|| {
                response
                    .strip_prefix("ERROR ")
                    .unwrap_or("Windows system tunnel failed.")
                    .to_owned()
            })?
            .to_owned();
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
        let response = control
            .set_nonblocking(false)
            .and_then(|_| control.set_read_timeout(Some(Duration::from_secs(30))))
            .and_then(|_| control.shutdown(std::net::Shutdown::Write))
            .map_err(|error| error.to_string())
            .and_then(|_| {
                let mut reader = BufReader::new(control);
                let mut response = String::new();
                read_limited_line(&mut reader, &mut response)
                    .map_err(|_| "Windows tunnel helper did not confirm cleanup.".to_owned())?;
                if response.starts_with("FAILED ") {
                    read_limited_line(&mut reader, &mut response)
                        .map_err(|_| "Windows tunnel helper did not confirm cleanup.".to_owned())?;
                }
                if response.trim() == "STOPPED" {
                    Ok(())
                } else {
                    Err(response
                        .strip_prefix("ERROR ")
                        .unwrap_or("Windows tunnel cleanup failed.")
                        .trim()
                        .to_owned())
                }
            });
        response.or_else(|error| cleanup_after_helper_exit().map_err(|cleanup| format!("{error} {cleanup}")))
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

pub fn verify_public_ip(interface: &str) -> Result<network::PublicIp, String> {
    crate::windows_routes::verify(interface)?;
    let index = crate::windows_routes::interface_index(interface)?;
    crate::http::with_tunnel_interface(index, || network::public_ip(None))
}

fn peer_process_id(stream: &TcpStream) -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCP_STATE_ESTAB, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    let local = stream.local_addr().ok()?;
    let peer = stream.peer_addr().ok()?;
    if local.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST)
        || peer.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) { return None; }
    for _ in 0..10 {
        let mut size = 0u32;
        unsafe { GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_ALL, 0); }
        if size < 4 || size > 16 * 1024 * 1024 { return None; }
        let mut table = vec![0u32; (size as usize + 3) / 4];
        let result = unsafe { GetExtendedTcpTable(table.as_mut_ptr().cast(), &mut size, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_ALL, 0) };
        if result == 0 {
            let count = table[0] as usize;
            let capacity = (size as usize).saturating_sub(4) / std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
            if count > capacity { return None; }
            let rows = unsafe { std::slice::from_raw_parts(table.as_ptr().add(1).cast::<MIB_TCPROW_OWNER_PID>(), count) };
            let loopback = u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets());
            if let Some(row) = rows.iter().find(|row| row.dwState == MIB_TCP_STATE_ESTAB as u32 && row.dwLocalAddr == loopback
                && row.dwRemoteAddr == loopback
                && u16::from_be(row.dwLocalPort as u16) == peer.port()
                && u16::from_be(row.dwRemotePort as u16) == local.port()) {
                return Some(row.dwOwningPid);
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
    None
}

#[cfg(test)]
mod ipc_tests {
    use super::*;
    use std::process::{Command, Stdio};

    #[test]
    fn cleanup_detects_an_active_tunnel_helper() {
        let is_active = || std::thread::spawn(CleanupLock::helper_active).join().unwrap().unwrap();
        assert!(!is_active());
        let lock = TunnelLock::acquire().unwrap();
        assert!(is_active());
        drop(lock);
        assert!(!is_active());
    }

    #[test]
    #[ignore = "started by the IPC integration test"]
    fn peer_child() {
        let port = std::env::var("FOXRAY_TEST_IPC_PORT").unwrap().parse::<u16>().unwrap();
        let parent = std::env::var("FOXRAY_TEST_IPC_PARENT").unwrap().parse::<u32>().unwrap();
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        assert_eq!(peer_process_id(&stream), Some(parent));
        stream.write_all(b"ok").unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut acknowledgement = [0; 1];
        stream.read_exact(&mut acknowledgement).unwrap();
    }

    #[test]
    #[ignore = "starts a second process to verify Windows IPC ownership"]
    fn authenticates_both_tcp_peers() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "tunnel::ipc_tests::peer_child", "--nocapture"])
            .env("FOXRAY_TEST_IPC_PORT", listener.local_addr().unwrap().port().to_string())
            .env("FOXRAY_TEST_IPC_PARENT", std::process::id().to_string())
            .stdout(Stdio::null()).stderr(Stdio::inherit()).spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let (mut stream, _) = loop {
            match listener.accept() {
                Ok(pair) => break pair,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
                Err(error) => { let _ = child.kill(); panic!("IPC child did not connect: {error}"); }
            }
        };
        assert_eq!(peer_process_id(&stream), Some(child.id()));
        assert_ne!(peer_process_id(&stream), Some(std::process::id()));
        let mut response = [0; 2];
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        stream.read_exact(&mut response).unwrap();
        assert_eq!(&response, b"ok");
        stream.write_all(b"!").unwrap();
        assert!(child.wait().unwrap().success());
    }
}

fn launch_elevated_helper(port: u16, token: &str) -> Result<u32, String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::{Foundation::CloseHandle, System::Threading::GetProcessId,
        UI::{Shell::{ShellExecuteExW, SHELLEXECUTEINFOW, SEE_MASK_NOCLOSEPROCESS}, WindowsAndMessaging::SW_HIDE}};

    let exe = std::env::current_exe().map_err(|error| error.to_string())?;
    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let exe: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let params: Vec<u16> = format!("--tun-helper-ipc {port} {token} {}\0", std::process::id())
        .encode_utf16()
        .collect();
    let mut execute = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: verb.as_ptr(),
        lpFile: exe.as_ptr(),
        lpParameters: params.as_ptr(),
        nShow: SW_HIDE,
        ..Default::default()
    };
    if unsafe { ShellExecuteExW(&mut execute) } == 0 || execute.hProcess.is_null() {
        return Err(
            "Windows administrator permission was declined or the helper could not start.".into(),
        );
    }
    let pid = unsafe { GetProcessId(execute.hProcess) };
    unsafe { CloseHandle(execute.hProcess); }
    if pid == 0 { return Err("Could not identify the Windows tunnel helper.".into()); }
    Ok(pid)
}

fn cleanup_after_helper_exit() -> Result<(), String> {
    use std::{os::windows::ffi::OsStrExt, time::Duration};
    use windows_sys::Win32::{
        Foundation::{CloseHandle, WAIT_OBJECT_0},
        System::Threading::{GetExitCodeProcess, WaitForSingleObject},
        UI::{Shell::{ShellExecuteExW, SHELLEXECUTEINFOW, SEE_MASK_NOCLOSEPROCESS}, WindowsAndMessaging::SW_HIDE},
    };
    let exe = std::env::current_exe().map_err(|error| error.to_string())?;
    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let exe: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let params: Vec<u16> = "--tun-helper-cleanup\0".encode_utf16().collect();
    let mut execute = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: verb.as_ptr(),
        lpFile: exe.as_ptr(),
        lpParameters: params.as_ptr(),
        nShow: SW_HIDE,
        ..Default::default()
    };
    if unsafe { ShellExecuteExW(&mut execute) } == 0 || execute.hProcess.is_null() {
        return Err("Windows kept Kill Switch protection active. Approve Foxray cleanup when disconnecting.".into());
    }
    let waited = unsafe { WaitForSingleObject(execute.hProcess, Duration::from_secs(40).as_millis() as u32) };
    let mut exit_code = u32::MAX;
    let got_code = unsafe { GetExitCodeProcess(execute.hProcess, &mut exit_code) };
    unsafe { CloseHandle(execute.hProcess) };
    if waited == WAIT_OBJECT_0 && got_code != 0 && exit_code == 0 {
        Ok(())
    } else {
        Err("Could not clean the previous Windows tunnel. Kill Switch remains active.".into())
    }
}

pub fn cleanup_helper() -> Result<(), String> {
    let _lock = CleanupLock::acquire()?;
    let directory = tunnel_directory()?;
    let journal = directory.join("tunnel-routes-v1.json");
    crate::windows_routes::recover_stale(&journal)?;
    crate::firewall::cleanup_stale()?;
    match std::fs::remove_file(directory.join("tunnel-session-v1.json")) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("Could not remove the protected tunnel session record: {error}")),
    }
}

pub fn cleanup_stale_session() -> Result<(), String> {
    let directory = tunnel_directory()?;
    let marker = directory.join("tunnel-session-v1.json");
    let journal = directory.join("tunnel-routes-v1.json");
    if !marker.exists() && !journal.exists() {
        return Ok(());
    }
    if CleanupLock::helper_active()? {
        return Ok(());
    }
    cleanup_after_helper_exit()
}

pub fn helper(args: Vec<String>) -> Result<(), String> {
    if args.len() != 3 {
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
    let parent_pid = args[2].parse::<u32>().ok().filter(|pid| *pid != 0)
        .ok_or("Invalid tunnel parent process.")?;

    let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut control = loop {
        match TcpStream::connect_timeout(&endpoint, Duration::from_secs(2)) {
            Ok(stream) => break stream,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(150)),
            Err(_) => return Err("Foxray closed before the tunnel helper connected.".into()),
        }
    };
    if peer_process_id(&control) != Some(parent_pid) {
        return Err("Tunnel control peer is not the Foxray parent process.".into());
    }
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

    let kill_switch = request["kill_switch"]
        .as_bool()
        .ok_or("Kill Switch setting was invalid.")?;
    let firewall_bypass = request["firewall_bypass"]
        .as_array()
        .ok_or("Kill Switch bypass rules were invalid.")?
        .iter()
        .map(|value| {
            value
                .as_str()
                .ok_or("Invalid Kill Switch bypass rule")
                .and_then(|value| {
                    crate::routing::parse_bypass(value)
                        .map_err(|_| "Invalid Kill Switch bypass rule")
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let vpn_endpoints = request["vpn_endpoints"]
        .as_array()
        .ok_or("VPN endpoint bypasses were missing.")?
        .iter()
        .map(|value| {
            value.as_str().ok_or("Invalid VPN endpoint bypass")
                .and_then(|value| value.parse::<SocketAddr>().map_err(|_| "Invalid VPN endpoint bypass"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if vpn_endpoints.iter().any(|endpoint| endpoint.port() == 0 || !endpoint.ip().is_ipv4()
        || !bypass.iter().any(|route| route.contains(&endpoint.ip())))
    {
        return Err("VPN endpoint bypasses did not match the tunnel routes.".into());
    }
    if firewall_bypass.iter().any(|entry| !bypass.contains(entry)) {
        return Err("Kill Switch bypass does not match the requested routes.".into());
    }
    crate::logfile::note(&format!("windows helper: starting for proxy {local} and VPN server {upstream}"));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_helper(&mut control, local, bypass, kill_switch, firewall_bypass, vpn_endpoints)
    }))
    .unwrap_or_else(|_| Err("Windows tunnel helper stopped unexpectedly while configuring the adapter.".into()));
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
    kill_switch: bool,
    firewall_bypass: Vec<cidr::IpCidr>,
    vpn_endpoints: Vec<SocketAddr>,
) -> Result<(), String> {
    let _exclusive = TunnelLock::acquire()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?;
    runtime.block_on(async {
        let gateway: IpAddr = TUN_GATEWAY.into();
        let address: IpAddr = TUN_ADDRESS.into();
        let netmask: IpAddr = TUN_NETMASK.into();
        let dll_path = extract_wintun()?;
        let journal = dll_path.with_file_name("tunnel-routes-v1.json");
        crate::windows_routes::recover_stale(&journal)?;
        let name = "Foxray";
        let mut config = tun::Configuration::default();
        config
            .tun_name(name)
            .address(address)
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
        write_tunnel_marker(&dll_path)?;
        let firewall = Some(if kill_switch {
            crate::firewall::KillSwitch::install(&tun_name, &firewall_bypass, &vpn_endpoints)?
        } else {
            crate::firewall::KillSwitch::install_dns_protection(&tun_name)?
        });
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

        let mut routes = crate::windows_routes::Routes::setup(
            &tun_name,
            gateway,
            &bypass,
            &firewall_bypass,
            journal,
        )?;

        control
            .set_read_timeout(None)
            .map_err(|error| error.to_string())?;
        let stop = CancellationToken::new();
        let mut proxy = tokio::spawn(tun2proxy::run(device, 1500, args, stop.clone()));
        tokio::task::yield_now().await;
        if proxy.is_finished() {
            let result = proxy.await.map_err(|error| error.to_string())?;
            return Err(format!("Tunnel packet processing could not start: {}", result.err().map_or_else(|| "stopped".to_owned(), |error| error.to_string())));
        }
        let thread_stop = stop.clone();
        let mut reader = control.try_clone().map_err(|error| error.to_string())?;
        let (closed_tx, closed_rx) = mpsc::sync_channel(1);
        thread::spawn(move || {
            let mut byte = [0_u8; 1];
            let _ = reader.read(&mut byte);
            thread_stop.cancel();
            let _ = closed_tx.send(());
        });
        let mut closed = tokio::task::spawn_blocking(move || { let _ = closed_rx.recv(); });
        writeln!(control, "READY {tun_name}").map_err(|error| error.to_string())?;
        control.flush().map_err(|error| error.to_string())?;
        let mut route_check = tokio::time::interval(Duration::from_secs(2));
        let mut manual_stop = false;
        let result = loop {
            tokio::select! {
                result = &mut proxy => {
                    let result = result.map_err(|error| error.to_string()).and_then(|result| result.map_err(|error| error.to_string()));
                    break result.and(Err("Tunnel packet processing stopped unexpectedly.".to_owned()));
                }
                _ = &mut closed => {
                    manual_stop = true;
                    stop.cancel();
                    break proxy.await.map_err(|error| error.to_string()).and_then(|result| result.map_err(|error| error.to_string()));
                }
                _ = route_check.tick() => {
                    if let Err(error) = routes.refresh_disconnected_bypasses() {
                        stop.cancel();
                        let _ = proxy.await;
                        break Err(error);
                    }
                },
            }
        };
        if result.is_err() && firewall.is_some() && !manual_stop {
            let _ = writeln!(control, "FAILED Tunnel packet processing stopped");
            let _ = control.flush();
            let _ = closed.await;
        }
        let route_cleanup = routes.cleanup();
        let firewall_cleanup = if route_cleanup.is_ok() {
            firewall
                .map(crate::firewall::KillSwitch::disable)
                .transpose()
                .map(|_| ())
        } else {
            firewall.map(crate::firewall::KillSwitch::leave_policy_installed);
            Ok(())
        };
        let _ = std::fs::remove_file(&dll_path);
        let marker_cleanup = if route_cleanup.is_ok() && firewall_cleanup.is_ok() {
            remove_tunnel_marker(&dll_path)
        } else {
            Ok(())
        };
        result?;
        route_cleanup?;
        firewall_cleanup?;
        marker_cleanup?;
        let _ = writeln!(control, "STOPPED");
        let _ = control.flush();
        Ok(())
    })
}

struct TunnelLock(windows_sys::Win32::Foundation::HANDLE);

struct CleanupLock(windows_sys::Win32::Foundation::HANDLE);

impl CleanupLock {
    fn helper_active() -> Result<bool, String> {
        use windows_sys::Win32::{
            Foundation::{CloseHandle, GetLastError, WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT},
            System::Threading::{
                OpenMutexW, ReleaseMutex, WaitForSingleObject, SYNCHRONIZATION_SYNCHRONIZE,
            },
        };
        let name: Vec<u16> = "Global\\FoxrayTunnelSession".encode_utf16().chain(Some(0)).collect();
        let mutex = unsafe { OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, 0, name.as_ptr()) };
        if mutex.is_null() {
            let error = unsafe { GetLastError() };
            if error == 2 { return Ok(false); }
            return Err(format!("Could not inspect the previous tunnel session: {}", std::io::Error::from_raw_os_error(error as i32)));
        }
        let waited = unsafe { WaitForSingleObject(mutex, 0) };
        if waited == WAIT_OBJECT_0 || waited == WAIT_ABANDONED {
            unsafe { ReleaseMutex(mutex) };
        }
        unsafe { CloseHandle(mutex) };
        match waited {
            WAIT_TIMEOUT => Ok(true),
            WAIT_OBJECT_0 | WAIT_ABANDONED => Ok(false),
            _ => Err("Could not inspect the previous tunnel session.".into()),
        }
    }

    fn acquire() -> Result<Self, String> {
        use windows_sys::Win32::{
            Foundation::{
                CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, SetLastError, WAIT_ABANDONED,
                WAIT_OBJECT_0,
            },
            System::Threading::{CreateMutexW, WaitForSingleObject},
        };
        let name: Vec<u16> = "Global\\FoxrayTunnelSession".encode_utf16().chain(Some(0)).collect();
        unsafe { SetLastError(0) };
        let mutex = unsafe { CreateMutexW(std::ptr::null(), 1, name.as_ptr()) };
        if mutex.is_null() {
            let error = std::io::Error::last_os_error();
            return Err(format!("Could not open the tunnel session lock: {error}"));
        }
        let already_exists = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        if !already_exists { return Ok(Self(mutex)); }
        let waited = unsafe { WaitForSingleObject(mutex, Duration::from_secs(8).as_millis() as u32) };
        if waited == WAIT_OBJECT_0 || waited == WAIT_ABANDONED {
            Ok(Self(mutex))
        } else {
            unsafe { CloseHandle(mutex) };
            Err("The previous Foxray tunnel helper is still active; stale-session cleanup was skipped.".into())
        }
    }
}

impl Drop for CleanupLock {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                windows_sys::Win32::System::Threading::ReleaseMutex(self.0);
                windows_sys::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

impl TunnelLock {
    fn acquire() -> Result<Self, String> {
        use windows_sys::Win32::{
            Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, SetLastError},
            System::Threading::CreateMutexW,
        };
        let name: Vec<u16> = "Global\\FoxrayTunnelSession"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        unsafe { SetLastError(0) };
        let handle = unsafe { CreateMutexW(std::ptr::null(), 1, name.as_ptr()) };
        if handle.is_null() {
            return Err(format!(
                "Could not lock the Windows tunnel: {}",
                io::Error::last_os_error()
            ));
        }
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            unsafe { CloseHandle(handle) };
            return Err("Another Foxray tunnel session is already running.".into());
        }
        Ok(Self(handle))
    }
}

impl Drop for TunnelLock {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::System::Threading::ReleaseMutex(self.0);
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

fn tunnel_directory() -> Result<std::path::PathBuf, String> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
    let mut buffer = vec![0u16; 32768];
    let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if length == 0 || length >= buffer.len() {
        return Err("Could not find the Windows system directory for Wintun.".into());
    }
    let mut directory = std::path::PathBuf::from(std::ffi::OsString::from_wide(&buffer[..length]));
    directory.push("Foxray");
    Ok(directory)
}

fn write_tunnel_marker(dll_path: &std::path::Path) -> Result<(), String> {
    use std::io::Write;
    let marker = dll_path.with_file_name("tunnel-session-v1.json");
    let mut file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).open(marker)
        .map_err(|error| format!("Could not record the protected tunnel session: {error}"))?;
    let record = serde_json::json!({"version": 1, "pid": std::process::id(), "nonce": format!("{:032x}", rand::random::<u128>())});
    file.write_all(&serde_json::to_vec(&record).map_err(|error| error.to_string())?)
        .and_then(|_| file.sync_all())
        .map_err(|error| format!("Could not record the protected tunnel session: {error}"))
}

fn remove_tunnel_marker(dll_path: &std::path::Path) -> Result<(), String> {
    match std::fs::remove_file(dll_path.with_file_name("tunnel-session-v1.json")) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("Could not remove the protected tunnel session record: {error}")),
    }
}

fn extract_wintun() -> Result<std::path::PathBuf, String> {
    use std::io::ErrorKind;
    let dir = tunnel_directory()?;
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


fn run_with_timeout(mut command: Command, timeout: Duration) -> io::Result<std::process::Output> {
    use std::process::Stdio;
    let mut child = command.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let deadline = Instant::now() + timeout;
    loop {
        if child.try_wait()?.is_some() {
            return child.wait_with_output();
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(io::ErrorKind::TimedOut, "Windows network command timed out"));
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn run_powershell(script: &str) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    let mut command = Command::new("powershell.exe");
    command.creation_flags(0x08000000).args([
        "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script,
    ]);
    let output = run_with_timeout(command, Duration::from_secs(30))
        .map_err(|error| format!("Could not run Windows network configuration: {error}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        Err(if stderr.is_empty() { String::from_utf8_lossy(&output.stdout).trim().to_owned() } else { stderr })
    }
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
