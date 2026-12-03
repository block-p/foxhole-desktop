// SOCKS5 UDP relay with HTTP/2 CONNECT-UDP to the Firefox VPN peer.
use crate::{proxy::Upstream, routing::Path};
use bytes::{Buf, Bytes, BytesMut};
use std::{
    collections::HashMap,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::mpsc,
    task::{AbortHandle, JoinHandle, JoinSet},
    time::timeout,
};
use zeroize::Zeroizing;

const TIMEOUT: Duration = Duration::from_secs(12);
const IDLE: Duration = Duration::from_secs(60);
const MAX_DATAGRAM: usize = 65_507;

struct AbortOnDrop(AbortHandle);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub async fn associate(
    client: &mut TcpStream,
    upstream: Arc<Upstream>,
    requested_port: u16,
) -> io::Result<()> {
    let relay = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?);
    let port = relay.local_addr()?.port().to_be_bytes();
    client
        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, port[0], port[1]])
        .await?;
    let mut peer = None;
    let mut input = vec![0; u16::MAX as usize];
    let mut control = [0; 1];
    let mut tasks = JoinSet::new();
    let mut flows = HashMap::new();
    loop {
        tokio::select! {
            _ = client.read(&mut control) => return Ok(()),
            completed = tasks.join_next_with_id(), if !tasks.is_empty() => {
                if let Some(completed) = completed {
                    let id = match completed { Ok((id, ())) => id, Err(error) => error.id() };
                    flows.retain(|_, (_, task)| *task != id);
                }
            }
            packet = relay.recv_from(&mut input) => {
                let (len, from) = packet?;
                if !from.ip().is_loopback() || (requested_port != 0 && requested_port != from.port())
                    || peer.is_some_and(|known| known != from) { continue; }
                let Some((host, port, split)) = target(&input[..len]) else { continue; };
                let path = upstream.rules.proxy_path(&host);
                if path == Path::Block || len - split > MAX_DATAGRAM { continue; }
                peer = Some(from);
                let key = (host.clone(), port);
                let payload = Bytes::copy_from_slice(&input[split..len]);
                if let Some((sender, _)) = flows.get(&key) {
                    let sender: &mpsc::Sender<Bytes> = sender;
                    if sender.try_send(payload).is_err() {
                        upstream.traffic.udp_queue_drops.fetch_add(1, Ordering::Relaxed);
                    }
                } else if flows.len() < 24 {
                    let Ok(permit) = upstream.udp_limit.clone().try_acquire_owned() else {
                        upstream.traffic.udp_queue_drops.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    let (sender, receiver) = mpsc::channel(32);
                    let _ = sender.try_send(payload);
                    let relay = relay.clone();
                    let upstream = upstream.clone();
                    let prefix = input[..split].to_vec();
                    let task = tasks.spawn(async move {
                        let _permit = permit;
                        let reply = Reply { relay, peer: from, prefix };
                        let _ = match path {
                            Path::Direct => direct_flow(&host, port, receiver, reply).await,
                            Path::Vpn => vpn_flow(&upstream, &host, port, receiver, reply).await,
                            Path::Block => unreachable!(),
                        };
                    });
                    flows.insert(key, (sender, task.id()));
                } else {
                    upstream.traffic.udp_queue_drops.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
}

fn target(packet: &[u8]) -> Option<(String, u16, usize)> {
    if packet.get(..3)? != [0, 0, 0] {
        return None;
    }
    let (host, end) = match packet.get(3)? {
        1 => (
            Ipv4Addr::from(<[u8; 4]>::try_from(packet.get(4..8)?).ok()?).to_string(),
            8,
        ),
        4 => (
            Ipv6Addr::from(<[u8; 16]>::try_from(packet.get(4..20)?).ok()?).to_string(),
            20,
        ),
        3 => {
            let end = 5 + usize::from(*packet.get(4)?);
            let host = std::str::from_utf8(packet.get(5..end)?).ok()?;
            if host.is_empty()
                || !host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
            {
                return None;
            }
            (host.to_owned(), end)
        }
        _ => return None,
    };
    let port = u16::from_be_bytes(packet.get(end..end + 2)?.try_into().ok()?);
    (port != 0).then_some((host, port, end + 2))
}

struct Reply {
    relay: Arc<UdpSocket>,
    peer: SocketAddr,
    prefix: Vec<u8>,
}

impl Reply {
    async fn send(&self, data: &[u8]) -> io::Result<()> {
        let mut packet = Vec::with_capacity(self.prefix.len() + data.len());
        packet.extend_from_slice(&self.prefix);
        packet.extend_from_slice(data);
        self.relay.send_to(&packet, self.peer).await?;
        Ok(())
    }
}

async fn direct_flow(
    host: &str,
    port: u16,
    mut packets: mpsc::Receiver<Bytes>,
    reply: Reply,
) -> io::Result<()> {
    let peer = timeout(TIMEOUT, tokio::net::lookup_host((host, port)))
        .await??
        .next()
        .ok_or_else(|| io::Error::other("Host did not resolve"))?;
    let socket = UdpSocket::bind(if peer.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    socket.connect(peer).await?;
    let mut buffer = vec![0; MAX_DATAGRAM];
    loop {
        tokio::select! {
            _ = tokio::time::sleep(IDLE) => return Ok(()),
            input = packets.recv() => match input {
                Some(input) => { socket.send(&input).await?; }
                None => return Ok(()),
            },
            len = socket.recv(&mut buffer) => reply.send(&buffer[..len?]).await?,
        }
    }
}

async fn open(
    upstream: &Upstream,
    host: &str,
    port: u16,
) -> io::Result<(AbortOnDrop, h2::SendStream<Bytes>, h2::RecvStream)> {
    let endpoint = upstream.endpoint.read().unwrap().clone();
    let socket = TcpStream::connect(endpoint.address).await?;
    let tls = upstream
        .udp_tls
        .connect(endpoint.name.clone(), socket)
        .await?;
    if tls.get_ref().1.alpn_protocol() != Some(b"h2") {
        return Err(io::Error::other("The VPN server did not negotiate HTTP/2"));
    }
    let (mut sender, connection) = h2::client::handshake(tls).await.map_err(io::Error::other)?;
    let driver: JoinHandle<_> = tokio::spawn(connection);
    let guard = AbortOnDrop(driver.abort_handle());
    while !sender.is_extended_connect_protocol_enabled() {
        if driver.is_finished() {
            return Err(io::Error::other("The HTTP/2 connection closed"));
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    sender = sender.ready().await.map_err(io::Error::other)?;
    const HOST_ENCODING: &percent_encoding::AsciiSet = &percent_encoding::CONTROLS.add(b':');
    let host = percent_encoding::utf8_percent_encode(host, HOST_ENCODING);
    let uri = format!(
        "https://{}:{}/.well-known/masque/udp/{host}/{port}/",
        endpoint.name.to_str(),
        endpoint.address.port()
    );
    let token = {
        let pass = upstream.pass.read().unwrap();
        if pass.expires <= Instant::now() {
            return Err(io::Error::other("VPN pass expired"));
        }
        Zeroizing::new(format!("Bearer {}", pass.token.as_str()))
    };
    let mut auth = http::HeaderValue::from_str(&token).map_err(io::Error::other)?;
    auth.set_sensitive(true);
    let request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(uri)
        .header("capsule-protocol", "?1")
        .header("proxy-authorization", auth)
        .extension(h2::ext::Protocol::from_static("connect-udp"))
        .body(())
        .map_err(io::Error::other)?;
    let (response, send) = sender
        .send_request(request, false)
        .map_err(io::Error::other)?;
    let response = response.await.map_err(io::Error::other)?;
    if !response.status().is_success() {
        upstream
            .traffic
            .udp_rejections
            .fetch_add(1, Ordering::Relaxed);
        return Err(io::Error::other(format!(
            "VPN rejected UDP: {}",
            response.status()
        )));
    }
    Ok((guard, send, response.into_body()))
}

async fn vpn_flow(
    upstream: &Upstream,
    host: &str,
    port: u16,
    mut packets: mpsc::Receiver<Bytes>,
    reply: Reply,
) -> io::Result<()> {
    let (_driver, mut send, mut recv) = match timeout(TIMEOUT, open(upstream, host, port)).await {
        Ok(result) => result?,
        Err(error) => {
            upstream
                .traffic
                .udp_timeouts
                .fetch_add(1, Ordering::Relaxed);
            return Err(error.into());
        }
    };
    let mut pending = Bytes::new();
    let mut payload_len = 0;
    let mut incoming = BytesMut::new();
    loop {
        tokio::select! {
            _ = tokio::time::sleep(IDLE) => return Ok(()),
            item = packets.recv(), if pending.is_empty() => match item {
                Some(data) => {
                    payload_len = data.len();
                    pending = capsule(&data);
                    send.reserve_capacity(pending.len());
                }
                None => return Ok(()),
            },
            available = std::future::poll_fn(|cx| send.poll_capacity(cx)), if !pending.is_empty() => {
                let size = available.ok_or_else(|| io::Error::other("UDP stream closed"))?
                    .map_err(io::Error::other)?.min(pending.len());
                if size != 0 {
                    send.send_data(pending.split_to(size), false).map_err(io::Error::other)?;
                    if pending.is_empty() { upstream.traffic.sent.fetch_add(payload_len as u64, Ordering::Relaxed); }
                }
            },
            item = recv.data() => {
                let Some(chunk) = item else { return Ok(()); };
                let chunk = chunk.map_err(io::Error::other)?;
                incoming.extend_from_slice(&chunk);
                recv.flow_control().release_capacity(chunk.len()).map_err(io::Error::other)?;
                while let Some((datagram, used)) = take_capsule(&incoming)? {
                    if let Some(data) = datagram {
                        reply.send(data).await?;
                        upstream.traffic.received.fetch_add(data.len() as u64, Ordering::Relaxed);
                    }
                    incoming.advance(used);
                }
                if incoming.len() > u16::MAX as usize + 16 {
                    return Err(io::Error::other("Oversized UDP capsule"));
                }
            }
        }
    }
}

fn capsule(data: &[u8]) -> Bytes {
    let mut result = Vec::with_capacity(data.len() + 6);
    result.push(0);
    let len = data.len() + 1;
    if len < 64 {
        result.push(len as u8);
    } else if len < 16_384 {
        result.extend_from_slice(&((len as u16) | 0x4000).to_be_bytes());
    } else {
        result.extend_from_slice(&((len as u32) | 0x8000_0000).to_be_bytes());
    }
    result.push(0);
    result.extend_from_slice(data);
    result.into()
}

fn varint(input: &[u8]) -> Option<(u64, usize)> {
    let first = *input.first()?;
    let len = 1 << (first >> 6);
    let value = input
        .get(1..len)?
        .iter()
        .fold(u64::from(first & 63), |value, byte| {
            (value << 8) | u64::from(*byte)
        });
    Some((value, len))
}

fn take_capsule(input: &[u8]) -> io::Result<Option<(Option<&[u8]>, usize)>> {
    let Some((kind, head)) = varint(input) else {
        return Ok(None);
    };
    let Some((len, length_bytes)) = varint(&input[head..]) else {
        return Ok(None);
    };
    if len > u16::MAX as u64 {
        return Err(io::Error::other("Oversized UDP capsule"));
    }
    let start = head + length_bytes;
    let end = start + len as usize;
    let Some(body) = input.get(start..end) else {
        return Ok(None);
    };
    let data = if kind == 0 {
        varint(body)
            .filter(|(context, _)| *context == 0)
            .map(|(_, size)| &body[size..])
    } else {
        None
    };
    Ok(Some((data, end)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socks_udp_targets_parse_ipv4_ipv6_and_domain_names() {
        let ipv4 = [0, 0, 0, 1, 198, 51, 100, 10, 0x46, 0x50, 1, 2, 3];
        assert_eq!(target(&ipv4), Some(("198.51.100.10".into(), 18_000, 10)));

        let mut ipv6 = vec![0, 0, 0, 4];
        ipv6.extend_from_slice(&"2001:db8::10".parse::<Ipv6Addr>().unwrap().octets());
        ipv6.extend_from_slice(&[0x01, 0xbb, 0xaa]);
        assert_eq!(target(&ipv6), Some(("2001:db8::10".into(), 443, 22)));

        let domain = b"\x00\x00\x00\x03\x0bexample.com\x01\xbbdata";
        assert_eq!(target(domain), Some(("example.com".into(), 443, 18)));
    }

    #[test]
    fn capsule_datagrams_round_trip_through_the_largest_supported_payload() {
        for size in [0, 1, 63, 64, 16_383, 16_384, MAX_DATAGRAM] {
            let payload = vec![0x5a; size];
            let encoded = capsule(&payload);
            let (decoded, used) = take_capsule(&encoded).unwrap().unwrap();
            assert_eq!(decoded, Some(payload.as_slice()), "payload size {size}");
            assert_eq!(used, encoded.len(), "payload size {size}");
        }
    }

    #[test]
    fn incomplete_capsules_wait_for_more_bytes_and_unknown_capsules_are_skipped() {
        let encoded = capsule(b"video datagram");
        for end in 0..encoded.len() {
            assert!(take_capsule(&encoded[..end]).unwrap().is_none());
        }

        let mut input = BytesMut::from(&[1, 0][..]);
        input.extend_from_slice(&capsule(b"next"));
        let (unknown, used) = take_capsule(&input).unwrap().unwrap();
        assert_eq!(unknown, None);
        input.advance(used);
        let (next, used) = take_capsule(&input).unwrap().unwrap();
        assert_eq!(next, Some(&b"next"[..]));
        assert_eq!(used, input.len());
    }
}
