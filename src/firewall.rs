use std::{
    io::Write,
    net::SocketAddr,
    process::{Command, Stdio},
};

const NFT: &str = "/usr/sbin/nft";
const TABLE: &str = "foxhole_guard";

pub struct KillSwitch;

impl KillSwitch {
    pub fn install(
        interface: &str,
        peer: SocketAddr,
        bypass: &[cidr::IpCidr],
    ) -> Result<Self, String> {
        let family = if peer.is_ipv4() { "ip" } else { "ip6" };
        let mut rules = format!(
            "create table inet {TABLE}\n             add chain inet {TABLE} output {{ type filter hook output priority 0; policy drop; }}\n             add rule inet {TABLE} output oifname \"lo\" accept\n             add rule inet {TABLE} output oifname \"{interface}\" accept\n             add rule inet {TABLE} output {family} daddr {} tcp dport {} accept\n             add rule inet {TABLE} output ip6 hoplimit 255 icmpv6 type {{ nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }} accept\n",
            peer.ip(),
            peer.port(),
        );
        for cidr in bypass {
            let family = if cidr.is_ipv6() { "ip6" } else { "ip" };
            rules.push_str(&format!(
                "add rule inet {TABLE} output {family} daddr {cidr} accept\n"
            ));
        }
        apply(&rules)?;
        Ok(Self)
    }

    pub fn remove(self) -> Result<(), String> {
        apply(&format!("delete table inet {TABLE}\n"))
    }
}

fn apply(rules: &str) -> Result<(), String> {
    let mut child = Command::new(NFT)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("Could not start nftables for the Kill Switch: {error}"))?;
    let write = child.stdin.take().unwrap().write_all(rules.as_bytes());
    let output = child
        .wait_with_output()
        .map_err(|error| error.to_string())?;
    if !output.status.success() {
        let error = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "The Kill Switch could not change nftables: {}",
            error.trim()
        ));
    }
    write.map_err(|error| error.to_string())
}
