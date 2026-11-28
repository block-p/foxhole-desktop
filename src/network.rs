use serde_json::Value;
use std::net::{IpAddr, SocketAddr};
pub struct PublicIp {
    pub address: IpAddr,
    pub place: String,
    pub network: String,
}

fn get(url: &str, proxy: Option<SocketAddr>) -> Option<String> {
    let response = match proxy {
        Some(proxy) => crate::http::get_via_proxy(url, proxy),
        None => crate::http::get_limited(url, &[], 65_536),
    }
    .ok()?;
    (200..300)
        .contains(&response.status)
        .then(|| String::from_utf8_lossy(&response.body).trim().to_owned())
}

pub fn public_ip(proxy: Option<SocketAddr>) -> Result<PublicIp, String> {
    public_ip_filtered(proxy, |_| true)
}

pub fn proxy_public_ip(proxy: SocketAddr, routes: [bool; 2]) -> Result<PublicIp, String> {
    public_ip_filtered(Some(proxy), |host| match host {
        "ipwho.is" => routes[0],
        "api.ipify.org" => routes[1],
        _ => false,
    })
}

fn public_ip_filtered(
    proxy: Option<SocketAddr>,
    allowed: impl Fn(&str) -> bool,
) -> Result<PublicIp, String> {
    if let Some(doc) = allowed("ipwho.is")
        .then(|| get("https://ipwho.is/", proxy))
        .flatten()
        .and_then(|body| serde_json::from_str::<Value>(&body).ok())
        .filter(|doc| doc["success"] == true)
        && let Some(address) = doc["ip"].as_str().and_then(|ip| ip.parse().ok())
    {
        let place = ["city", "country"]
            .iter()
            .filter_map(|key| doc[key].as_str().filter(|s| !s.is_empty()))
            .collect::<Vec<_>>()
            .join(", ");
        let network = doc["connection"]["org"]
            .as_str()
            .or_else(|| doc["connection"]["isp"].as_str())
            .unwrap_or_default();
        return Ok(PublicIp {
            address,
            place,
            network: network.into(),
        });
    }
    let address = allowed("api.ipify.org")
        .then(|| get("https://api.ipify.org/", proxy))
        .flatten()
        .and_then(|ip| ip.parse().ok())
        .ok_or("Public IP lookup failed.")?;
    Ok(PublicIp {
        address,
        place: String::new(),
        network: String::new(),
    })
}

/// Lifetime interface counters from the kernel. The interface name lets the UI
/// discard a sample when Wi-Fi, Ethernet or another default route takes over.
#[cfg(target_os = "linux")]
pub fn interface_traffic() -> Option<(String, u64, u64)> {
    let routes = std::fs::read_to_string("/proc/net/route").ok()?;
    let name = routes
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().take(8).collect();
            if fields.len() != 8
                || fields[1] != "00000000"
                || fields[7] != "00000000"
                || u16::from_str_radix(fields[3], 16).ok()? & 1 == 0
            {
                return None;
            }
            Some((fields[6].parse::<u32>().ok()?, fields[0]))
        })
        .min_by_key(|(metric, _)| *metric)?
        .1;
    let counters = std::fs::read_to_string("/proc/net/dev").ok()?;
    let (_, values) = counters.lines().find_map(|line| {
        let (interface, values) = line.split_once(':')?;
        (interface.trim() == name).then_some((interface, values))
    })?;
    let mut values = values.split_whitespace();
    let down = values.next()?.parse().ok()?;
    let up = values.nth(7)?.parse().ok()?;
    Some((name.to_owned(), down, up))
}

/// Verify TLS as part of the probe: a local TUN can answer the TCP handshake
/// before it has reached the VPN server.
pub fn rank_endpoints(
    endpoints: Vec<(String, u16, Option<SocketAddr>)>,
) -> Vec<(usize, std::time::Duration)> {
    use std::time::Duration;
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return Vec::new();
    };
    let mut roots = tokio_rustls::rustls::RootCertStore::empty();
    #[cfg(any(target_os = "android", target_os = "ios"))]
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    let mut config = tokio_rustls::rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
    let mut results = runtime.block_on(async {
        let mut probes = tokio::task::JoinSet::new();
        for (index, (host, port, pinned)) in endpoints.into_iter().enumerate() {
            let tls = tls.clone();
            probes.spawn(async move {
                probe_endpoint(host, port, pinned, tls)
                    .await
                    .map(|elapsed| (index, elapsed))
            });
        }
        let mut results = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(10), async {
            while let Some(result) = probes.join_next().await {
                if let Ok(Some(result)) = result {
                    results.push(result);
                }
            }
        })
        .await;
        results
    });
    runtime.shutdown_background();
    results.sort_by_key(|(index, elapsed)| (*elapsed, *index));
    results
}

async fn probe_endpoint(
    host: String,
    port: u16,
    pinned: Option<SocketAddr>,
    tls: tokio_rustls::TlsConnector,
) -> Option<std::time::Duration> {
    use std::time::{Duration, Instant};
    use tokio::{
        net::{TcpStream, lookup_host},
        task::JoinSet,
        time::timeout,
    };
    timeout(Duration::from_secs(9), async {
        let addresses = match pinned {
            Some(address) => vec![address],
            None => lookup_host((host.as_str(), port))
                .await
                .ok()?
                .take(8)
                .collect(),
        };
        let name = tokio_rustls::rustls::pki_types::ServerName::try_from(host).ok()?;
        let mut attempts = JoinSet::new();
        for address in addresses {
            let name = name.clone();
            let tls = tls.clone();
            attempts.spawn(async move {
                let start = Instant::now();
                let stream = TcpStream::connect(address).await.ok()?;
                tls.connect(name, stream).await.ok()?;
                Some(start.elapsed())
            });
        }
        while let Some(result) = attempts.join_next().await {
            if let Ok(Some(elapsed)) = result {
                return Some(elapsed);
            }
        }
        None
    })
    .await
    .ok()
    .flatten()
}
