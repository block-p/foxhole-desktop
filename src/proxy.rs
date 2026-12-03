use crate::routing::{Path, Rules};
use crate::{account::FirefoxAccount, auth, guardian::Pass, network, serverlist::Server};
use std::{
    fs, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    thread,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinSet,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, RootCertStore, pki_types::ServerName},
};
use zeroize::Zeroizing;

#[derive(Default)]
pub struct Traffic {
    pub received: AtomicU64,
    pub sent: AtomicU64,
    pub(crate) udp_queue_drops: AtomicU64,
    pub(crate) udp_timeouts: AtomicU64,
    pub(crate) udp_rejections: AtomicU64,
}

pub const DEFAULT_LOCAL_IP: &str = "127.0.0.1";
pub const DEFAULT_LOCAL_PORT: u16 = 1080;

pub fn local_bind(ip: &str, port: &str) -> Result<SocketAddr, String> {
    let ip = ip
        .parse::<IpAddr>()
        .map_err(|_| "Enter a loopback or wildcard IP address.".to_owned())?;
    if !ip.is_loopback() && !ip.is_unspecified() {
        return Err("Use a loopback or wildcard address (0.0.0.0 or ::).".into());
    }
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|port| *port >= 1024)
        .ok_or("Enter a port from 1024 to 65535.")?;
    Ok(SocketAddr::new(ip, port))
}

pub fn load_local_settings() -> (String, String) {
    let defaults = (DEFAULT_LOCAL_IP.to_owned(), DEFAULT_LOCAL_PORT.to_string());
    let Ok(path) = crate::routing::config_dir() else {
        return defaults;
    };
    let Ok(contents) = fs::read_to_string(path.join("proxy.conf")) else {
        return defaults;
    };
    let mut parts = contents.split_ascii_whitespace();
    let (Some(ip), Some(port)) = (parts.next(), parts.next()) else {
        return defaults;
    };
    if parts.next().is_some() || local_bind(ip, port).is_err() {
        return defaults;
    }
    (ip.to_owned(), port.to_owned())
}

pub fn save_local_settings(ip: &str, port: &str) -> Result<(), String> {
    local_bind(ip, port)?;
    let path = crate::routing::config_dir()?.join("proxy.conf");
    fs::create_dir_all(path.parent().unwrap()).map_err(|error| error.to_string())?;
    fs::write(path, format!("{ip} {port}\n")).map_err(|error| error.to_string())
}

pub struct Proxy {
    pub local: SocketAddr,
    pub upstream: SocketAddr,
    pub traffic: Arc<Traffic>,
    state: Arc<Upstream>,
    account: Arc<RwLock<FirefoxAccount>>,
    login_required: Arc<AtomicBool>,
    account_generation: Arc<AtomicU64>,
    pub initial_ip: Option<network::PublicIp>,
    recovering: Arc<AtomicBool>,
    failure: Arc<RwLock<Option<String>>>,
    ip_routes: [bool; 2],
    stop: Option<oneshot::Sender<()>>,
    worker: thread::JoinHandle<()>,
}

impl Proxy {
    pub fn start(
        account: FirefoxAccount,
        server: Server,
        bind: Option<SocketAddr>,
        rules: Rules,
        prefer_ipv4: bool,
    ) -> Result<Self, String> {
        if !server.hostname.ends_with(".fastly-masque.net") {
            return Err("Mozilla did not supply a recognized Firefox VPN endpoint.".into());
        }
        let pass = auth::request_vpn_token(&account)?;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        let roots = root_certificates();
        let mut config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let mut udp_config = config.clone();
        udp_config.alpn_protocols = vec![b"h2".to_vec()];
        let udp_tls = TlsConnector::from(Arc::new(udp_config));
        let tls = TlsConnector::from(Arc::new(config));
        let name = ServerName::try_from(server.hostname.clone()).map_err(|e| e.to_string())?;
        let (upstream, listener) = rt.block_on(async {
            let addresses = tokio::time::timeout(
                Duration::from_secs(6),
                tokio::net::lookup_host((server.hostname.as_str(), server.port)),
            )
            .await
            .map_err(|_| "VPN server DNS lookup timed out.".to_owned())?
            .map_err(|e| format!("VPN server DNS lookup failed: {e}"))?
            .collect::<Vec<_>>();
            let addresses = if prefer_ipv4 {
                addresses
                    .into_iter()
                    .filter(SocketAddr::is_ipv4)
                    .collect::<Vec<_>>()
            } else {
                addresses
            };
            if addresses.is_empty() {
                return Err(
                    "The selected VPN server has no IPv4 address for system tunnel routing.".into(),
                );
            }
            let mut candidates = JoinSet::new();
            for address in addresses {
                let tls = tls.clone();
                let name = name.clone();
                candidates.spawn(async move {
                    match tokio::time::timeout(Duration::from_secs(12), async {
                        let stream = TcpStream::connect(address)
                            .await
                            .map_err(|error| format!("TCP connection failed: {error}"))?;
                        tls.connect(name, stream)
                            .await
                            .map_err(|error| format!("TLS handshake failed: {error}"))?;
                        Ok::<_, String>(address)
                    })
                    .await
                    {
                        Ok(result) => result,
                        Err(_) => Err("Connection timed out (TCP or TLS).".to_owned()),
                    }
                });
            }
            let mut last_error = None;
            while let Some(candidate) = candidates.join_next().await {
                match candidate {
                    Ok(Ok(address)) => {
                        let listener = TcpListener::bind(
                            bind.unwrap_or_else(|| SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
                        )
                        .await
                        .map_err(|e| format!("Could not start local proxy: {e}"))?;
                        return Ok((address, listener));
                    }
                    Ok(Err(error)) => last_error = Some(error),
                    Err(_) => last_error = Some("Connection task failed.".into()),
                }
            }
            Err(last_error.unwrap_or_else(|| "No VPN server address responded.".into()))
        })?;
        let local = reachable_local(listener.local_addr().map_err(|e| e.to_string())?);
        let (stop, stop_rx) = oneshot::channel();
        let traffic = Arc::new(Traffic::default());
        let failure = Arc::new(RwLock::new(None));
        let ip_routes =
            ["ipwho.is", "api.ipify.org"].map(|host| rules.proxy_path(host) == Path::Vpn);
        let health_hosts = ["example.com", "www.mozilla.org"]
            .map(|host| (host, rules.proxy_path(host) == Path::Vpn));
        let state = Arc::new(Upstream {
            endpoint: RwLock::new(Endpoint {
                address: upstream,
                name,
            }),
            alternatives: RwLock::new(Vec::new()),
            #[cfg(any(target_os = "windows", target_os = "macos"))]
            renewal_addresses: RwLock::new(Vec::new()),
            rules,
            tls,
            udp_tls,
            udp_limit: Arc::new(tokio::sync::Semaphore::new(96)),
            pass: RwLock::new(pass),
            traffic: traffic.clone(),
        });
        let worker_failure = failure.clone();
        let account = Arc::new(RwLock::new(account));
        let login_required = Arc::new(AtomicBool::new(false));
        let account_generation = Arc::new(AtomicU64::new(0));
        let worker_account = account.clone();
        let worker_login_required = login_required.clone();
        let worker_account_generation = account_generation.clone();
        let recovering = Arc::new(AtomicBool::new(false));
        let worker_recovering = recovering.clone();
        let worker_state = state.clone();
        let worker = thread::Builder::new()
            .name("foxhole-proxy".into())
            .spawn(move || {
                rt.block_on(run(
                    listener,
                    worker_state,
                    worker_account,
                    worker_login_required,
                    worker_account_generation,
                    stop_rx,
                    worker_failure,
                    worker_recovering,
                ));
                rt.shutdown_background();
            })
            .map_err(|e| e.to_string())?;

        let mut proxy = Self {
            local,
            upstream,
            traffic,
            state,
            account,
            login_required,
            account_generation,
            initial_ip: None,
            failure,
            recovering,
            ip_routes,
            stop: Some(stop),
            worker,
        };
        match network::proxy_public_ip(proxy.local, proxy.ip_routes) {
            Ok(ip) => proxy.initial_ip = Some(ip),
            Err(error) => {
                let reachable = health_hosts.into_iter().any(|(host, through_vpn)| {
                    through_vpn
                        && crate::http::get_via_proxy(&format!("https://{host}/"), proxy.local)
                            .is_ok_and(|response| (200..400).contains(&response.status))
                });
                if !reachable {
                    return Err(format!("VPN traffic could not be verified. {error}"));
                }
            }
        }
        Ok(proxy)
    }

    pub fn ip_lookup(&self) -> (SocketAddr, [bool; 2]) {
        (self.local, self.ip_routes)
    }

    pub fn set_alternatives(&self, alternatives: Vec<Server>) {
        *self.state.alternatives.write().unwrap() = alternatives
            .into_iter()
            .map(|server| Alternative {
                server,
                addresses: Vec::new(),
            })
            .collect();
    }

    #[cfg(any(target_os = "windows", target_os = "macos"))]
    pub fn prepare_tunnel_alternatives(
        servers: Vec<Server>,
        cancelled: &AtomicBool,
    ) -> Vec<Alternative> {
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return Vec::new();
        };
        let resolved = runtime.block_on(async {
            let mut tasks = JoinSet::new();
            for server in servers
                .into_iter()
                .filter(|server| server.hostname.ends_with(".fastly-masque.net"))
                .take(32)
            {
                tasks.spawn(async move {
                    let addresses =
                        tokio::net::lookup_host((server.hostname.as_str(), server.port))
                            .await
                            .ok()?
                            .filter(|address| match address.ip() {
                                IpAddr::V4(ip) => {
                                    !ip.is_private()
                                        && !ip.is_loopback()
                                        && !ip.is_link_local()
                                        && !ip.is_unspecified()
                                        && !ip.is_multicast()
                                        && crate::routing::parse_bypass(&format!("{ip}/32")).is_ok()
                                }
                                IpAddr::V6(_) => false,
                            })
                            .take(4)
                            .collect::<Vec<_>>();
                    (!addresses.is_empty()).then_some(Alternative { server, addresses })
                });
            }
            let mut resolved = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(6), async {
                while !tasks.is_empty() && !cancelled.load(Ordering::Relaxed) {
                    tokio::select! {
                        result = tasks.join_next() => {
                            if let Some(Ok(Some(item))) = result { resolved.push(item); }
                        }
                        _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                    }
                }
            })
            .await;
            resolved
        });
        runtime.shutdown_background();
        resolved
    }

    #[cfg(any(target_os = "windows", target_os = "macos"))]
    pub fn set_tunnel_alternatives(&self, alternatives: Vec<Alternative>) {
        *self.state.alternatives.write().unwrap() = alternatives;
    }

    #[cfg(any(target_os = "windows", target_os = "macos"))]
    pub fn prepare_renewal_addresses(cancelled: &AtomicBool) -> Vec<(String, Vec<SocketAddr>)> {
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return Vec::new();
        };
        let resolved = runtime.block_on(async {
            let mut tasks = JoinSet::new();
            for host in ["api.accounts.firefox.com", "vpn.mozilla.org"] {
                tasks.spawn(async move {
                    let addresses = tokio::net::lookup_host((host, 443)).await.ok()?
                        .filter(|address| match address.ip() {
                            IpAddr::V4(ip) => !ip.is_private() && !ip.is_loopback()
                                && !ip.is_link_local() && !ip.is_unspecified() && !ip.is_multicast()
                                && crate::routing::parse_bypass(&format!("{ip}/32")).is_ok(),
                            IpAddr::V6(_) => false,
                        }).take(4).collect::<Vec<_>>();
                    (!addresses.is_empty()).then_some((host.to_owned(), addresses))
                });
            }
            let mut resolved = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(6), async {
                while !tasks.is_empty() && !cancelled.load(Ordering::Relaxed) {
                    tokio::select! {
                        result = tasks.join_next() => if let Some(Ok(Some(item))) = result { resolved.push(item); },
                        _ = tokio::time::sleep(Duration::from_millis(100)) => {},
                    }
                }
            }).await;
            resolved
        });
        runtime.shutdown_background();
        resolved
    }

    #[cfg(any(target_os = "windows", target_os = "macos"))]
    pub fn set_renewal_addresses(&self, addresses: Vec<(String, Vec<SocketAddr>)>) {
        *self.state.renewal_addresses.write().unwrap() = addresses;
    }

    pub fn stop_and_wait(mut self) {
        self.stop.take();
        let _ = self.worker.join();
    }

    pub fn recovering(&self) -> bool {
        self.recovering.load(Ordering::Relaxed)
    }

    pub fn failure(&self) -> Option<String> {
        self.failure.read().unwrap().clone()
    }

    pub fn login_required(&self) -> bool {
        self.login_required.load(Ordering::Acquire)
    }

    pub fn resume_with_account(&self, account: FirefoxAccount) -> bool {
        if !self.login_required() || !account.verified { return false; }
        let mut current = self.account.write().unwrap();
        if current.auth_token.as_str() == account.auth_token.as_str() { return false; }
        *current = account;
        self.account_generation.fetch_add(1, Ordering::Release);
        self.login_required.store(false, Ordering::Release);
        true
    }
}

fn reachable_local(address: SocketAddr) -> SocketAddr {
    match address.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => SocketAddr::new(Ipv4Addr::LOCALHOST.into(), address.port()),
        IpAddr::V6(ip) if ip.is_unspecified() => SocketAddr::new(std::net::Ipv6Addr::LOCALHOST.into(), address.port()),
        _ => address,
    }
}

#[cfg(test)]
mod bind_address_tests {
    use super::*;

    #[test]
    fn wildcard_listeners_use_matching_loopback_for_local_clients() {
        assert_eq!(reachable_local(local_bind("0.0.0.0", "1080").unwrap()), "127.0.0.1:1080".parse().unwrap());
        assert_eq!(reachable_local(local_bind("::", "1080").unwrap()), "[::1]:1080".parse().unwrap());
        assert!(local_bind("192.0.2.1", "1080").is_err());
    }
}

fn root_certificates() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    roots
}

#[derive(Clone)]
pub(crate) struct Endpoint {
    pub(crate) address: SocketAddr,
    pub(crate) name: ServerName<'static>,
}

fn same_server_endpoint(current: &Endpoint, server: &Server, address: SocketAddr) -> bool {
    current.address == address
        && current.address.port() == server.port
        && current
            .name
            .to_str()
            .eq_ignore_ascii_case(&server.hostname)
}

fn recovery_delay(retry_index: u32) -> Duration {
    Duration::from_secs(2_u64.saturating_pow(retry_index.saturating_add(1).min(6)).min(60))
}

#[derive(Clone)]
pub struct Alternative {
    server: Server,
    pub addresses: Vec<SocketAddr>,
}

#[cfg(test)]
mod recovery_tests {
    use super::*;

    fn current() -> Endpoint {
        Endpoint {
            address: "192.0.2.10:443".parse().unwrap(),
            name: ServerName::try_from("vpn1.fastly-masque.net".to_owned()).unwrap(),
        }
    }

    #[test]
    fn recovery_skips_the_current_server_address_but_keeps_other_endpoints() {
        let current = current();
        let same_server = Server {
            hostname: "vpn1.fastly-masque.net".into(),
            port: 443,
            quarantined: false,
        };
        assert!(same_server_endpoint(
            &current,
            &same_server,
            "192.0.2.10:443".parse().unwrap()
        ));
        assert!(!same_server_endpoint(
            &current,
            &same_server,
            "192.0.2.11:443".parse().unwrap()
        ));

        let other_server = Server {
            hostname: "vpn2.fastly-masque.net".into(),
            port: 443,
            quarantined: false,
        };
        assert!(!same_server_endpoint(
            &current,
            &other_server,
            "192.0.2.10:443".parse().unwrap()
        ));
    }

    #[test]
    fn recovery_backoff_starts_at_two_seconds_and_caps_at_sixty() {
        let delays = (0..8)
            .map(recovery_delay)
            .map(|delay| delay.as_secs())
            .collect::<Vec<_>>();
        assert_eq!(delays, [2, 4, 8, 16, 32, 60, 60, 60]);
    }
}

pub(crate) struct Upstream {
    pub(crate) rules: Rules,
    pub(crate) endpoint: RwLock<Endpoint>,
    alternatives: RwLock<Vec<Alternative>>,
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    renewal_addresses: RwLock<Vec<(String, Vec<SocketAddr>)>>,
    tls: TlsConnector,
    pub(crate) pass: RwLock<Pass>,
    pub(crate) traffic: Arc<Traffic>,
    pub(crate) udp_tls: TlsConnector,
    pub(crate) udp_limit: Arc<tokio::sync::Semaphore>,
}

async fn run(
    listener: TcpListener,
    upstream: Arc<Upstream>,
    account: Arc<RwLock<FirefoxAccount>>,
    login_required: Arc<AtomicBool>,
    account_generation: Arc<AtomicU64>,
    mut stop: oneshot::Receiver<()>,
    failure: Arc<RwLock<Option<String>>>,
    recovering: Arc<AtomicBool>,
) {
    let mut clients = JoinSet::new();
    let mut renewal = JoinSet::new();
    let mut health = JoinSet::new();
    let local_proxy = listener.local_addr().ok().map(reachable_local);
    let mut next_renewal = Instant::now();
    let mut next_probe = Instant::now() + Duration::from_secs(30);
    let mut retry = Duration::from_secs(2);
    let mut previous_generation = account_generation.load(Ordering::Acquire);
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    let mut renewal_attempt = 0usize;
    let mut failed_probes = 0;
    let mut recovery_retries = 0;
    let mut next_alternative = 0usize;
    let mut recovering_since: Option<Instant> = None;
    #[cfg(target_os = "windows")]
    let mut last_route = (
        crate::windows_routes::route_fingerprint(upstream.endpoint.read().unwrap().address.ip()),
        crate::windows_routes::physical_fingerprint(),
    );
    #[cfg(target_os = "windows")]
    let mut route_changed = false;
    #[cfg(target_os = "windows")]
    let mut renewal_route_changed = false;
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = &mut stop => break,
            _ = tick.tick() => {
                let now = Instant::now();
                let generation = account_generation.load(Ordering::Acquire);
                if generation != previous_generation {
                    previous_generation = generation;
                    retry = Duration::from_secs(2);
                    next_renewal = now;
                    recovering_since = None;
                    recovery_retries = 0;
                }
                #[cfg(target_os = "windows")]
                {
                    let route = (
                        crate::windows_routes::route_fingerprint(upstream.endpoint.read().unwrap().address.ip()),
                        crate::windows_routes::physical_fingerprint(),
                    );
                    if route != last_route {
                        last_route = route;
                        next_probe = now;
                        next_renewal = now;
                        route_changed = !health.is_empty();
                        renewal_route_changed |= !renewal.is_empty();
                    }
                }
                if recovering.load(Ordering::Relaxed) && !login_required.load(Ordering::Acquire) {
                    let started = *recovering_since.get_or_insert(now);
                    if now.duration_since(started) >= Duration::from_secs(180) {
                        *failure.write().unwrap() = Some("Connection lost after repeated reconnect attempts.".into());
                        break;
                    }
                } else {
                    recovering_since = None;
                }
                let expires = upstream.pass.read().unwrap().expires;
                if expires <= now {
                    if !recovering.swap(true, Ordering::Relaxed) {
                        recovery_retries = 0;
                        clients.abort_all();
                    }
                } else if !login_required.load(Ordering::Acquire) && now >= next_probe && health.is_empty() {
                    let upstream = upstream.clone();
                    let is_recovering = recovering.load(Ordering::Relaxed);
                    let alternatives = upstream.alternatives.read().unwrap().clone();
                    let candidate = if is_recovering && !alternatives.is_empty() {
                        let candidate = alternatives[next_alternative % alternatives.len()].clone();
                        next_alternative = next_alternative.wrapping_add(1);
                        Some(candidate)
                    } else { None };
                    health.spawn(async move {
                        let current = upstream.endpoint.read().unwrap().clone();
                        if probe(&upstream, &current).await { return true; }
                        let Some(candidate) = candidate else { return false; };
                        if !candidate.server.hostname.ends_with(".fastly-masque.net") { return false; }
                        let Ok(name) = ServerName::try_from(candidate.server.hostname.clone()) else { return false; };
                        let addresses = if candidate.addresses.is_empty() {
                            let Ok(Ok(addresses)) = tokio::time::timeout(
                                Duration::from_secs(6),
                                tokio::net::lookup_host((candidate.server.hostname.as_str(), candidate.server.port)),
                            ).await else { return false; };
                            addresses.take(4).collect::<Vec<_>>()
                        } else { candidate.addresses };
                        for address in addresses {
                            if same_server_endpoint(&current, &candidate.server, address) {
                                continue;
                            }
                            let endpoint = Endpoint { address, name: name.clone() };
                            if probe(&upstream, &endpoint).await {
                                *upstream.endpoint.write().unwrap() = endpoint;
                                return true;
                            }
                        }
                        false
                    });
                }
                if !login_required.load(Ordering::Acquire) && expires.saturating_duration_since(now) <= Duration::from_secs(90)
                    && now >= next_renewal && renewal.is_empty()
                {
                    let account = account.read().unwrap().clone();
                    let via_proxy = local_proxy.filter(|_| expires > now && !recovering.load(Ordering::Relaxed));
                    #[cfg(any(target_os = "windows", target_os = "macos"))]
                    let renewal_addresses = upstream.renewal_addresses.read().unwrap().iter()
                        .filter_map(|(host, addresses)| addresses.get(renewal_attempt % addresses.len().max(1)).map(|address| (host.clone(), *address)))
                        .collect::<Vec<_>>();
                    renewal.spawn_blocking(move || {
                        let renew = || if let Some(proxy) = via_proxy {
                            crate::http::with_renewal_proxy(proxy, || auth::request_vpn_token(&account))
                                .or_else(|_| auth::request_vpn_token(&account))
                        } else { auth::request_vpn_token(&account) };
                        #[cfg(any(target_os = "windows", target_os = "macos"))]
                        { crate::http::with_renewal_addresses(renewal_addresses, renew) }
                        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
                        { renew() }
                    });
                }
            }
            result = renewal.join_next(), if !renewal.is_empty() => {
                if let Some(Ok(Ok(pass))) = result {
                    #[cfg(any(target_os = "windows", target_os = "macos"))]
                    { renewal_attempt = 0; }
                    *upstream.pass.write().unwrap() = pass;
                    retry = Duration::from_secs(2);
                    next_renewal = Instant::now() + retry;
                    if recovering.load(Ordering::Relaxed) {
                        next_probe = Instant::now();
                    }
                } else if matches!(&result, Some(Ok(Err(error))) if error == auth::SESSION_INVALID) {
                    login_required.store(true, Ordering::Release);
                    if !recovering.swap(true, Ordering::Relaxed) {
                        recovery_retries = 0;
                        clients.abort_all();
                    }
                    health.abort_all();
                } else {
                    #[cfg(any(target_os = "windows", target_os = "macos"))]
                    { renewal_attempt = renewal_attempt.wrapping_add(1); }
                    next_renewal = Instant::now() + retry;
                    retry = (retry * 2).min(Duration::from_secs(60));
                }
                #[cfg(target_os = "windows")]
                if renewal_route_changed {
                    renewal_route_changed = false;
                    if !login_required.load(Ordering::Acquire) {
                        next_renewal = Instant::now();
                    }
                }
            }
            result = health.join_next(), if !health.is_empty() => {
                if login_required.load(Ordering::Acquire) { continue; }
                if matches!(result, Some(Ok(true))) && upstream.pass.read().unwrap().expires > Instant::now() {
                    failed_probes = 0;
                    recovery_retries = 0;
                    recovering.store(false, Ordering::Relaxed);
                    next_probe = Instant::now() + Duration::from_secs(30);
                } else {
                    failed_probes = (failed_probes + 1).min(6);
                    if failed_probes >= 3 && !recovering.swap(true, Ordering::Relaxed) {
                        recovery_retries = 0;
                        clients.abort_all();
                    }
                    let delay = if recovering.load(Ordering::Relaxed) {
                        let delay = recovery_delay(recovery_retries);
                        recovery_retries = recovery_retries.saturating_add(1);
                        delay
                    } else {
                        Duration::from_secs(2_u64.pow(failed_probes).min(60))
                    };
                    next_probe = Instant::now() + delay;
                }
                #[cfg(target_os = "windows")]
                if route_changed {
                    next_probe = Instant::now();
                    route_changed = false;
                }
            }
            connection = listener.accept(), if clients.len() < 256 => {
                match connection {
                    Ok((client, _)) if !recovering.load(Ordering::Relaxed) => {
                        let upstream = upstream.clone();
                        clients.spawn(async move { let _ = serve(client, upstream).await; });
                    }
                    Ok(_) => {}
                    Err(error) => {
                        *failure.write().unwrap() = Some(format!("Local proxy stopped: {error}"));
                        break;
                    }
                }
            }
            _ = clients.join_next(), if !clients.is_empty() => {}
        }
    }
    let traffic = &upstream.traffic;
    let drops = traffic
        .udp_queue_drops
        .load(std::sync::atomic::Ordering::Relaxed);
    let timeouts = traffic
        .udp_timeouts
        .load(std::sync::atomic::Ordering::Relaxed);
    let rejections = traffic
        .udp_rejections
        .load(std::sync::atomic::Ordering::Relaxed);
    if drops != 0 || timeouts != 0 || rejections != 0 {
        eprintln!(
            "Foxray UDP: queue drops={drops}, setup timeouts={timeouts}, upstream rejections={rejections}"
        );
    }
}

async fn probe(upstream: &Upstream, endpoint: &Endpoint) -> bool {
    for host in ["example.com", "www.mozilla.org"] {
        let check = async {
            let proxy = connect_to(upstream, endpoint, &format!("{host}:443")).await?;
            let name = ServerName::try_from(host).map_err(io::Error::other)?;
            let mut origin = upstream.tls.connect(name, proxy).await?;
            let request = format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
            origin.write_all(request.as_bytes()).await?;
            let headers = read_headers(&mut origin, Vec::new()).await?;
            let status = std::str::from_utf8(&headers)
                .ok()
                .and_then(|headers| headers.lines().next())
                .and_then(|line| line.split_ascii_whitespace().nth(1))
                .and_then(|status| status.parse::<u16>().ok());
            Ok::<_, io::Error>(status.is_some_and(|code| (200..400).contains(&code)))
        };
        if matches!(
            tokio::time::timeout(Duration::from_secs(5), check).await,
            Ok(Ok(true))
        ) {
            return true;
        }
    }
    false
}

async fn serve(mut client: TcpStream, upstream: Arc<Upstream>) -> io::Result<()> {
    let first = tokio::time::timeout(Duration::from_secs(15), client.read_u8()).await??;
    let socks = first == 5;
    let socks_target = if socks {
        let (command, authority, port) =
            tokio::time::timeout(Duration::from_secs(15), socks_request(&mut client)).await??;
        if command == 3 {
            return crate::udp::associate(&mut client, upstream, port).await;
        }
        Some(authority)
    } else {
        None
    };
    let remote = tokio::time::timeout(Duration::from_secs(15), async {
        let mut forward_head = None;
        let authority = if let Some(target) = socks_target {
            target
        } else {
            let head = read_headers(&mut client, vec![first]).await?;
            let (authority, head) = parse_http_proxy_head(&head)?;
            forward_head = head;
            authority
        };
        let mut result = open_route(&upstream, &authority).await;
        if let (Ok(remote), Some(head)) = (&mut result, &forward_head) {
            match remote {
                RouteStream::Direct(stream) => stream.write_all(head).await?,
                RouteStream::Vpn(stream) => stream.write_all(head).await?,
            }
        }
        if socks {
            let status = match &result {
                Ok(_) => 0,
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => 2,
                Err(_) => 1,
            };
            client
                .write_all(&[5, status, 0, 1, 0, 0, 0, 0, 0, 0])
                .await?;
        } else if forward_head.is_none() || result.is_err() {
            let reply: &[u8] = match &result {
                Ok(_) => b"HTTP/1.1 200 Connection Established\r\n\r\n",
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                    b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n"
                }
                Err(_) => b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n",
            };
            client.write_all(reply).await?;
        }
        result
    })
    .await??;
    match remote {
        RouteStream::Direct(mut remote) => {
            tokio::io::copy_bidirectional(&mut client, &mut remote).await?;
        }
        RouteStream::Vpn(mut remote) => {
            let mut client = Counted(client, &upstream.traffic);
            tokio::io::copy_bidirectional(&mut client, &mut remote).await?;
        }
    }
    Ok(())
}

fn parse_http_proxy_head(head: &[u8]) -> io::Result<(String, Option<Vec<u8>>)> {
    let line_end = head
        .windows(2)
        .position(|bytes| bytes == b"\r\n")
        .ok_or_else(|| io::Error::other("Invalid HTTP request line"))?;
    let line = std::str::from_utf8(&head[..line_end]).map_err(io::Error::other)?;
    let mut fields = line.split_ascii_whitespace();
    let method = fields.next().unwrap_or_default();
    let target = fields.next().unwrap_or_default();
    let version = fields.next().unwrap_or_default();
    if fields.next().is_some() || !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return Err(io::Error::other("Invalid HTTP request line"));
    }
    if method == "CONNECT" {
        return Ok((target.to_owned(), None));
    } else {
        let url = url::Url::parse(target).map_err(io::Error::other)?;
        if url.scheme() != "http" || !url.username().is_empty() || url.password().is_some() {
            return Err(io::Error::other("Invalid HTTP proxy target"));
        }
        let host = url
            .host_str()
            .ok_or_else(|| io::Error::other("Missing HTTP host"))?;
        let host = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.to_owned()
        };
        let authority = format!("{host}:{}", url.port_or_known_default().unwrap_or(80));
        let path = match url.query() {
            Some(query) => format!("{}?{query}", url.path()),
            None => url.path().to_owned(),
        };
        let mut rewritten = format!("{method} {path} {version}\r\n").into_bytes();
        for header in std::str::from_utf8(&head[line_end + 2..])
            .map_err(io::Error::other)?
            .split("\r\n")
            .filter(|header| !header.is_empty())
        {
            let name = header
                .split_once(':')
                .ok_or_else(|| io::Error::other("Invalid HTTP header"))?
                .0;
            if name.eq_ignore_ascii_case("proxy-authorization")
                || name.eq_ignore_ascii_case("proxy-connection")
                || name.eq_ignore_ascii_case("connection")
            {
                continue;
            }
            rewritten.extend_from_slice(header.as_bytes());
            rewritten.extend_from_slice(b"\r\n");
        }
        rewritten.extend_from_slice(b"Connection: close\r\n\r\n");
        return Ok((authority, Some(rewritten)));
    }
}

async fn socks_request(client: &mut TcpStream) -> io::Result<(u8, String, u16)> {
    let count = client.read_u8().await?;
    let mut methods = vec![0; count.into()];
    client.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        client.write_all(&[5, 255]).await?;
        return Err(io::Error::other("Unsupported SOCKS authentication"));
    }
    client.write_all(&[5, 0]).await?;
    let mut header = [0; 4];
    client.read_exact(&mut header).await?;
    if header[0] != 5 || !matches!(header[1], 1 | 3) || header[2] != 0 {
        client.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Err(io::Error::other("Only SOCKS TCP CONNECT is supported"));
    }
    let host = match header[3] {
        1 => Ipv4Addr::from(client.read_u32().await?).to_string(),
        3 => {
            let mut name = vec![0; client.read_u8().await?.into()];
            client.read_exact(&mut name).await?;
            String::from_utf8(name).map_err(io::Error::other)?
        }
        4 => format!("[{}]", Ipv6Addr::from(client.read_u128().await?)),
        _ => return Err(io::Error::other("Unsupported address type")),
    };
    let port = client.read_u16().await?;
    Ok((header[1], format!("{host}:{port}"), port))
}

async fn read_headers(
    stream: &mut (impl AsyncRead + Unpin),
    mut head: Vec<u8>,
) -> io::Result<Vec<u8>> {
    while head.len() < 16384 {
        head.push(stream.read_u8().await?);
        if head.ends_with(b"\r\n\r\n") {
            return Ok(head);
        }
    }
    Err(io::Error::other("Oversized HTTP header"))
}

enum RouteStream {
    Direct(TcpStream),
    Vpn(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

async fn open_route(upstream: &Upstream, authority: &str) -> io::Result<RouteStream> {
    let (host, port) = authority
        .rsplit_once(':')
        .ok_or_else(|| io::Error::other("Invalid target"))?;
    let valid_host = if let Some(ip) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        ip.parse::<Ipv6Addr>().is_ok()
    } else {
        !host.is_empty()
            && host.len() <= 253
            && (host.parse::<IpAddr>().is_ok()
                || host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b)))
    };
    if !valid_host
        || port.parse::<u16>().ok().filter(|p| *p > 0).is_none()
        || !port.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(io::Error::other("Invalid target"));
    }
    match upstream.rules.proxy_path(host) {
        Path::Direct => {
            return TcpStream::connect((host, port.parse::<u16>().unwrap()))
                .await
                .map(RouteStream::Direct);
        }
        Path::Block => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Blocked by a routing rule",
            ));
        }
        Path::Vpn => {}
    }
    connect(upstream, authority)
        .await
        .map(|stream| RouteStream::Vpn(Box::new(stream)))
}

async fn connect(
    upstream: &Upstream,
    authority: &str,
) -> io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let endpoint = upstream.endpoint.read().unwrap().clone();
    connect_to(upstream, &endpoint, authority).await
}

async fn connect_to(
    upstream: &Upstream,
    endpoint: &Endpoint,
    authority: &str,
) -> io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let stream = TcpStream::connect(endpoint.address).await?;
    let mut remote = upstream.tls.connect(endpoint.name.clone(), stream).await?;
    let request = {
        let pass = upstream.pass.read().unwrap();
        if pass.expires <= Instant::now() {
            return Err(io::Error::other("VPN pass expired"));
        }
        Zeroizing::new(format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: Bearer {}\r\n\r\n",
            pass.token.as_str()
        ))
    };
    remote.write_all(request.as_bytes()).await?;
    let head = read_headers(&mut remote, Vec::new()).await?;
    let status = std::str::from_utf8(&head)
        .ok()
        .and_then(|header| header.lines().next()?.split_ascii_whitespace().nth(1));
    if status != Some("200") {
        return Err(io::Error::other("VPN server refused CONNECT"));
    }
    Ok(remote)
}

struct Counted<'a>(TcpStream, &'a Traffic);
impl AsyncRead for Counted<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.0).poll_read(cx, buf);
        self.1
            .sent
            .fetch_add((buf.filled().len() - before) as u64, Ordering::Relaxed);
        result
    }
}
impl AsyncWrite for Counted<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.0).poll_write(cx, bytes);
        if let Poll::Ready(Ok(n)) = result {
            self.1.received.fetch_add(n as u64, Ordering::Relaxed);
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod http_proxy_tests {
    use super::parse_http_proxy_head;

    #[test]
    fn forwards_absolute_http_requests_without_proxy_credentials() {
        let (target, head) = parse_http_proxy_head(b"GET http://example.com:8080/a?b=1 HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: secret\r\nProxy-Connection: keep-alive\r\n\r\n").unwrap();
        assert_eq!(target, "example.com:8080");
        assert_eq!(
            head.unwrap(),
            b"GET /a?b=1 HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
        );
    }

    #[test]
    fn accepts_connect_and_rejects_non_http_targets() {
        let (target, head) =
            parse_http_proxy_head(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n")
                .unwrap();
        assert_eq!(target, "example.com:443");
        assert!(head.is_none());
        assert!(
            parse_http_proxy_head(
                b"GET https://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"
            )
            .is_err()
        );
        assert!(
            parse_http_proxy_head(
                b"GET http://user:pass@example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"
            )
            .is_err()
        );
    }
}
