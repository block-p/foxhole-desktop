use std::net::SocketAddr;

thread_local! {
    static RENEWAL_PROXY: std::cell::Cell<Option<SocketAddr>> = const { std::cell::Cell::new(None) };
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    static RENEWAL_ADDRESSES: std::cell::RefCell<Vec<(String, SocketAddr)>> = const { std::cell::RefCell::new(Vec::new()) };
    #[cfg(target_os = "windows")]
    static TUNNEL_INTERFACE: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

#[cfg(target_os = "windows")]
pub fn with_tunnel_interface<T>(index: u32, action: impl FnOnce() -> T) -> T {
    TUNNEL_INTERFACE.with(|slot| {
        struct Restore<'a>(&'a std::cell::Cell<Option<u32>>, Option<u32>);
        impl Drop for Restore<'_> {
            fn drop(&mut self) { self.0.set(self.1); }
        }
        let _restore = Restore(slot, slot.replace(Some(index)));
        action()
    })
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
pub fn with_renewal_addresses<T>(
    addresses: Vec<(String, SocketAddr)>,
    action: impl FnOnce() -> T,
) -> T {
    RENEWAL_ADDRESSES.with(|slot| {
        struct Restore<'a>(
            &'a std::cell::RefCell<Vec<(String, SocketAddr)>>,
            Vec<(String, SocketAddr)>,
        );
        impl Drop for Restore<'_> {
            fn drop(&mut self) {
                self.0.replace(std::mem::take(&mut self.1));
            }
        }
        let _restore = Restore(slot, slot.replace(addresses));
        action()
    })
}

pub fn with_renewal_proxy<T>(proxy: SocketAddr, action: impl FnOnce() -> T) -> T {
    RENEWAL_PROXY.with(|slot| {
        struct Restore<'a>(&'a std::cell::Cell<Option<SocketAddr>>, Option<SocketAddr>);
        impl Drop for Restore<'_> {
            fn drop(&mut self) {
                self.0.set(self.1);
            }
        }
        let _restore = Restore(slot, slot.replace(Some(proxy)));
        action()
    })
}

pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

pub fn get_via_proxy(url: &str, proxy: SocketAddr) -> Result<Response, String> {
    request("GET", url, &[], None, Some(proxy), None, 65_536)
}

pub fn get(url: &str, headers: &[(&str, &str)]) -> Result<Response, String> {
    get_limited(url, headers, 4_000_000)
}

pub fn post_json(url: &str, headers: &[(&str, &str)], body: &[u8]) -> Result<Response, String> {
    request(
        "POST",
        url,
        headers,
        Some(body),
        renewal_proxy(),
        None,
        4_000_000,
    )
}

pub fn get_limited(url: &str, headers: &[(&str, &str)], limit: usize) -> Result<Response, String> {
    request("GET", url, headers, None, renewal_proxy(), None, limit)
}

fn renewal_proxy() -> Option<SocketAddr> {
    RENEWAL_PROXY.with(|slot| slot.get())
}

#[cfg(target_os = "linux")]
pub fn get_at(url: &str, address: SocketAddr) -> Result<Response, String> {
    request("GET", url, &[], None, None, Some(address), 65_536)
}

fn request(
    method: &str,
    raw_url: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    proxy: Option<SocketAddr>,
    address: Option<SocketAddr>,
    limit: usize,
) -> Result<Response, String> {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        time::{Duration, timeout},
    };
    use tokio_rustls::{
        TlsConnector,
        rustls::{ClientConfig, RootCertStore, pki_types::ServerName},
    };

    let url = url::Url::parse(raw_url).map_err(|_| "Invalid HTTPS address.".to_owned())?;
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return Err("Only verified HTTPS requests are supported.".into());
    }
    let host = url.host_str().ok_or("HTTPS address has no host.")?;
    let port = url.port().unwrap_or(443);
    #[cfg(target_os = "windows")]
    let renewal_address = RENEWAL_ADDRESSES.with(|slot| {
        slot.borrow()
            .iter()
            .find(|(name, address)| name == host && address.port() == port)
            .map(|(_, address)| *address)
    });
    #[cfg(target_os = "windows")]
    let address = address.or(renewal_address);
    #[cfg(target_os = "windows")]
    let tunnel_interface = TUNNEL_INTERFACE.with(|slot| slot.get());
    let path = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_owned(),
    };
    if headers.iter().any(|(name, value)| {
        name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || value.bytes().any(|b| matches!(b, b'\r' | b'\n'))
    }) {
        return Err("Invalid HTTPS request header.".into());
    }

    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    let mut config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls = TlsConnector::from(std::sync::Arc::new(config));
    let server_name = ServerName::try_from(host.to_owned())
        .map_err(|_| "Invalid HTTPS server name.".to_owned())?;

    let (result, unclean_close) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "Could not start the HTTPS request.".to_owned())?
        .block_on(async {
            timeout(Duration::from_secs(22), async {
                let stream = if let Some(proxy) = proxy {
                    let mut stream = TcpStream::connect(proxy).await?;
                    stream.write_all(&[5, 1, 0]).await?;
                    let mut greeting = [0; 2];
                    stream.read_exact(&mut greeting).await?;
                    if greeting != [5, 0] {
                        return Err(std::io::Error::other("Local VPN proxy refused the connection."));
                    }
                    let host_bytes = host.as_bytes();
                    if host_bytes.len() > u8::MAX as usize {
                        return Err(std::io::Error::other("HTTPS host name is too long."));
                    }
                    let mut connect = vec![5, 1, 0, 3, host_bytes.len() as u8];
                    connect.extend_from_slice(host_bytes);
                    connect.extend_from_slice(&port.to_be_bytes());
                    stream.write_all(&connect).await?;
                    let mut reply = [0; 4];
                    stream.read_exact(&mut reply).await?;
                    if reply[0] != 5 || reply[1] != 0 {
                        return Err(std::io::Error::other("VPN proxy could not reach the IP service."));
                    }
                    let address_len = match reply[3] {
                        1 => 4,
                        4 => 16,
                        3 => {
                            let mut len = [0; 1];
                            stream.read_exact(&mut len).await?;
                            usize::from(len[0])
                        }
                        _ => return Err(std::io::Error::other("VPN proxy returned an invalid address.")),
                    };
                    let mut tail = vec![0; address_len + 2];
                    stream.read_exact(&mut tail).await?;
                    stream
                } else if let Some(address) = address {
                    if address.port() != port {
                        return Err(std::io::Error::other("HTTPS port mismatch."));
                    }
                    #[cfg(target_os = "windows")]
                    if renewal_address == Some(address) {
                        use std::os::windows::io::AsRawSocket;
                        use windows_sys::Win32::Networking::WinSock::{setsockopt, IPPROTO_IP, IP_UNICAST_IF};
                        let interface = crate::windows_routes::physical_interface()
                            .ok_or_else(|| std::io::Error::other("No active physical network interface."))?;
                        let socket = tokio::net::TcpSocket::new_v4()?;
                        let index = interface.to_be();
                        let result = unsafe { setsockopt(socket.as_raw_socket() as usize, IPPROTO_IP, IP_UNICAST_IF, (&index as *const u32).cast(), 4) };
                        if result != 0 { return Err(std::io::Error::last_os_error()); }
                        socket.connect(address).await?
                    } else {
                        TcpStream::connect(address).await?
                    }
                    #[cfg(not(target_os = "windows"))]
                    TcpStream::connect(address).await?
                } else {
                    #[cfg(target_os = "windows")]
                    if let Some(interface) = tunnel_interface {
                        use std::os::windows::io::AsRawSocket;
                        use windows_sys::Win32::Networking::WinSock::{setsockopt, IPPROTO_IP, IP_UNICAST_IF};
                        let address = tokio::net::lookup_host((host, port)).await?
                            .find(SocketAddr::is_ipv4)
                            .ok_or_else(|| std::io::Error::other("No IPv4 address for tunnel verification."))?;
                        let socket = tokio::net::TcpSocket::new_v4()?;
                        let index = interface.to_be();
                        let result = unsafe { setsockopt(socket.as_raw_socket() as usize, IPPROTO_IP, IP_UNICAST_IF, (&index as *const u32).cast(), 4) };
                        if result != 0 { return Err(std::io::Error::last_os_error()); }
                        socket.connect(address).await?
                    } else {
                        TcpStream::connect((host, port)).await?
                    }
                    #[cfg(not(target_os = "windows"))]
                    TcpStream::connect((host, port)).await?
                };

                let mut stream = tls.connect(server_name, stream).await?;
                let mut request = format!(
                    "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nAccept-Encoding: identity\r\n"
                );
                if let Some(body) = body {
                    request.push_str(&format!("Content-Length: {}\r\n", body.len()));
                }
                for (name, value) in headers {
                    request.push_str(name);
                    request.push_str(": ");
                    request.push_str(value);
                    request.push_str("\r\n");
                }
                request.push_str("\r\n");
                stream.write_all(request.as_bytes()).await?;
                if let Some(body) = body {
                    stream.write_all(body).await?;
                }
                let mut response = Vec::new();
                let unclean_close = match stream.take(limit as u64 + 1).read_to_end(&mut response).await {
                    Ok(_) => false,
                    Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => true,
                    Err(error) => return Err(error),
                };
                if response.len() > limit {
                    return Err(std::io::Error::other("HTTPS response exceeded the size limit."));
                }
                Ok::<_, std::io::Error>((response, unclean_close))
            })
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "HTTPS request timed out."))?
        })
        .map_err(|error| format!("HTTPS request failed: {error}"))?;

    parse_response(&result, unclean_close, limit)
}

fn parse_response(result: &[u8], unclean_close: bool, limit: usize) -> Result<Response, String> {
    let split = result
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .ok_or("HTTPS server returned an invalid response.")?;
    let header = std::str::from_utf8(&result[..split])
        .map_err(|_| "HTTPS server returned an invalid response.")?;
    let status = header
        .lines()
        .next()
        .and_then(|line| line.split_ascii_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or("HTTPS server returned an invalid status.")?;
    let mut payload = result[split + 4..].to_vec();
    let transfer_encoding = header
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(name, value)| {
            name.eq_ignore_ascii_case("transfer-encoding")
                .then_some(value.trim())
        });
    if transfer_encoding.is_some_and(|value| !value.eq_ignore_ascii_case("chunked")) {
        return Err("HTTPS server returned an unsupported transfer encoding.".into());
    }
    if transfer_encoding.is_some() {
        let mut decoded = Vec::new();
        let mut offset = 0;
        loop {
            let Some(end) = payload[offset..].windows(2).position(|v| v == b"\r\n") else {
                return Err("HTTPS server returned an invalid chunked response.".into());
            };
            let length = std::str::from_utf8(&payload[offset..offset + end])
                .ok()
                .and_then(|line| usize::from_str_radix(line.split(';').next()?, 16).ok())
                .ok_or("HTTPS server returned an invalid chunked response.")?;
            offset += end + 2;
            if length == 0 {
                if !payload[offset..].starts_with(b"\r\n")
                    && !payload[offset..].windows(4).any(|part| part == b"\r\n\r\n")
                {
                    return Err("HTTPS server returned incomplete chunk trailers.".into());
                }
                break;
            }
            let end = offset
                .checked_add(length)
                .filter(|end| end.checked_add(2).is_some_and(|tail| tail <= payload.len()))
                .ok_or("HTTPS server returned an incomplete response.")?;
            if &payload[end..end + 2] != b"\r\n" {
                return Err("HTTPS server returned an invalid chunk terminator.".into());
            }
            decoded.extend_from_slice(&payload[offset..end]);
            offset = end + 2;
            if decoded.len() > limit {
                return Err("HTTPS response exceeded the size limit.".into());
            }
        }
        payload = decoded;
    } else if let Some(length) = header
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(name, value)| name.eq_ignore_ascii_case("content-length").then_some(value))
    {
        if length.trim().parse::<usize>().ok() != Some(payload.len()) {
            return Err("HTTPS server returned an incomplete or invalid response body.".into());
        }
    } else if unclean_close && !matches!(status, 204 | 304) {
        return Err("HTTPS connection closed before the response could be verified.".into());
    }
    Ok(Response {
        status,
        body: payload,
    })
}

#[cfg(test)]
mod tests {
    use super::parse_response;

    #[test]
    fn parses_chunked_response_and_rejects_truncation() {
        let response =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntest\r\n0\r\n\r\n";
        assert_eq!(parse_response(response, true, 100).unwrap().body, b"test");
        assert!(parse_response(&response[..response.len() - 2], true, 100).is_err());
        assert!(
            parse_response(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFFFFFFFFFF\r\n",
                true,
                100
            )
            .is_err()
        );
    }

    #[test]
    fn checks_content_length_and_unclean_close() {
        assert!(
            parse_response(
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntest",
                true,
                100
            )
            .is_ok()
        );
        assert!(
            parse_response(
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\ntest",
                true,
                100
            )
            .is_err()
        );
        assert!(parse_response(b"HTTP/1.1 200 OK\r\n\r\ntest", true, 100).is_err());
        assert!(
            parse_response(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\ndata",
                false,
                100
            )
            .is_err()
        );
    }
}
