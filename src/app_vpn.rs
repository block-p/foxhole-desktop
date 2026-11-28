use std::{
    io::{self, BufRead, Write},
    net::{IpAddr, SocketAddr},
    os::fd::AsRawFd,
    os::unix::{fs::PermissionsExt, process::CommandExt},
    path::PathBuf,
    process::{ChildStdin, Command, Stdio},
    sync::{Arc, Mutex, mpsc},
    thread,
    time::Duration,
};
use tun2proxy::{ArgDns, Args, CancellationToken};

pub struct AppSession {
    pub name: String,
    // Closing this pipe stops the namespace and its descendants.
    _control: ChildStdin,
    exit: Arc<Mutex<Option<Result<(), String>>>>,
}

impl AppSession {
    pub fn is_alive(&self) -> bool {
        self.exit.lock().unwrap().is_none()
    }
    pub fn result(&self) -> Option<Result<(), String>> {
        self.exit.lock().unwrap().clone()
    }
}

pub fn launch_selected(proxy: SocketAddr, app: PathBuf) -> Result<AppSession, String> {
    let metadata = app
        .metadata()
        .map_err(|error| format!("Could not open selected program: {error}"))?;
    if !app.is_absolute() || !metadata.is_file() || metadata.permissions().mode() & 0o111 == 0 {
        return Err("Select an executable file, such as a browser binary.".into());
    }
    launch(proxy, app)
}

pub fn launch(proxy: SocketAddr, app: PathBuf) -> Result<AppSession, String> {
    let name = app
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let executable = std::env::current_exe().map_err(|error| error.to_string())?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?;
    let (local, remote) = runtime
        .block_on(async { tokio::net::UnixDatagram::pair() })
        .map_err(|error| error.to_string())?;
    let fd = remote.as_raw_fd();
    let mut command = Command::new("/usr/bin/unshare");
    command
        .args([
            "--user",
            "--map-current-user",
            "--net",
            "--mount",
            "--keep-caps",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "--propagation",
            "private",
            "--",
        ])
        .arg(executable)
        .arg("--app-vpn-child")
        .arg(fd.to_string())
        .arg(proxy.to_string())
        .arg(app)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    // The dedicated socket crosses only this exec. Other child processes keep CLOEXEC.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command
        .spawn()
        .map_err(|error| format!("Could not start app namespace: {error}"))?;
    drop(remote);
    let control = child.stdin.take().unwrap();
    let mut output = io::BufReader::new(child.stdout.take().unwrap());
    let (tx, rx) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let mut line = String::new();
        let _ = output.read_line(&mut line);
        let _ = tx.send(line);
    });
    let stop = CancellationToken::new();
    let wait_stop = stop.clone();
    let exit = Arc::new(Mutex::new(None));
    let child_exit = exit.clone();
    thread::spawn(move || {
        let result = child
            .wait()
            .map_err(|error| error.to_string())
            .and_then(|status| {
                if status.success() {
                    Ok(())
                } else {
                    Err(format!(
                        "The selected application or its VPN exited with {status}."
                    ))
                }
            });
        *child_exit.lock().unwrap() = Some(result);
        wait_stop.cancel();
    });
    thread::spawn(move || {
        let _ = runtime.block_on(async {
            tun2proxy::socket_transfer::process_socket_requests(&local, stop).await
        });
    });
    let response = rx
        .recv_timeout(Duration::from_secs(15))
        .map_err(|_| "Starting the app VPN timed out.")?;
    if response.trim() != "READY" {
        return Err(response
            .strip_prefix("ERROR ")
            .map(str::trim)
            .filter(|message| !message.is_empty())
            .unwrap_or(
                "The app VPN could not start. Linux user namespaces and /dev/net/tun are required.",
            )
            .into());
    }
    Ok(AppSession {
        name,
        _control: control,
        exit,
    })
}

pub fn child(
    fd: i32,
    proxy: SocketAddr,
    executable: PathBuf,
) -> Result<(), Box<dyn std::error::Error>> {
    // Without a separate network namespace this command must never modify the host network.
    if std::process::id() != 1 || !proxy.ip().is_loopback() || proxy.port() < 1024 || fd < 3 {
        return Err("Invalid app VPN namespace or endpoint.".into());
    }
    unsafe {
        if libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) < 0 {
            return Err(io::Error::last_os_error().into());
        }
    }
    let route = |arguments: &[&str]| -> io::Result<()> {
        let status = Command::new("/usr/sbin/ip").args(arguments).status()?;
        if !status.success() {
            return Err(io::Error::other("Could not set up an isolated app route"));
        }
        Ok(())
    };
    let dns: IpAddr = "172.31.255.1".parse()?;
    let mut resolver = tempfile::NamedTempFile::new()?;
    writeln!(resolver, "nameserver {dns}")?;
    resolver
        .as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o644))?;
    let mounted = Command::new("/usr/bin/mount")
        .arg("--bind")
        .arg(resolver.path())
        .arg("/etc/resolv.conf")
        .status()?;
    if !mounted.success() {
        return Err("Could not set up DNS inside the isolated namespace.".into());
    }
    drop(resolver);

    route(&["link", "set", "lo", "up"])?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let stop = CancellationToken::new();
        let parent = stop.clone();
        thread::spawn(move || {
            let _ = io::stdin().lock().fill_buf();
            parent.cancel();
        });
        let mut config = tun::Configuration::default();
        config.tun_name("fxapp").address("172.31.255.2").destination(dns)
            .netmask("255.255.255.252").mtu(1500).up();
        let device = tun::create_as_async(&config)?;
        route(&["route", "add", "default", "dev", "fxapp"])?;
        route(&["-6", "route", "add", "default", "dev", "fxapp"])?;
        let args = Args {
            proxy: format!("socks5://{proxy}").as_str().try_into()?,
            dns: ArgDns::Virtual, dns_addr: dns,
            socket_transfer_fd: Some(fd), ipv6_enabled: true, ..Default::default()
        };
        let mut app = tokio::process::Command::new("/usr/bin/setpriv")
            .args(["--no-new-privs", "--bounding-set=-all", "--inh-caps=-all", "--ambient-caps=-all", "--"])
            .arg(executable)
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::inherit())
            .kill_on_drop(true).spawn()?;
        println!("READY");
        let result = tokio::select! {
            result = tun2proxy::run(device, 1500, args, stop.clone()) => result.map(|_| ()).map_err(io::Error::other),
            result = app.wait() => result.and_then(|status| {
                if status.success() { Ok(()) } else { Err(io::Error::other("The selected application exited with an error")) }
            }),
            _ = stop.cancelled() => Ok(()),
        };
        result?;
        Ok(())
    })
}
