use cidr::IpCidr;
use std::{
    fs,
    io::Write,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
    ptr,
};
use windows_sys::Win32::{
    NetworkManagement::{IpHelper::*, Ndis::NET_LUID_LH},
    Networking::WinSock::*,
};

fn sock(ip: IpAddr) -> SOCKADDR_INET {
    match ip {
        IpAddr::V4(ip) => SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(ip.octets()),
                    },
                },
                ..Default::default()
            },
        },
        IpAddr::V6(ip) => SOCKADDR_INET {
            Ipv6: SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: ip.octets() },
                },
                ..Default::default()
            },
        },
    }
}
fn status(code: u32, context: &str) -> Result<(), String> {
    if code == 0 {
        Ok(())
    } else {
        Err(format!(
            "{context}: {}",
            std::io::Error::from_raw_os_error(code as i32)
        ))
    }
}
fn best(ip: IpAddr) -> Result<MIB_IPFORWARD_ROW2, String> {
    best_with_source(ip).map(|(route, _)| route)
}

fn best_with_source(ip: IpAddr) -> Result<(MIB_IPFORWARD_ROW2, IpAddr), String> {
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    status(
        unsafe {
            GetBestRoute2(
                ptr::null(),
                0,
                ptr::null(),
                &sock(ip),
                0,
                &mut route,
                &mut source,
            )
        },
        "Finding the original network route",
    )?;
    let (source, _) = address(source)?;
    Ok((route, source))
}

pub struct Routes {
    entries: Vec<MIB_IPFORWARD_ROW2>,
    ipv6: Option<MIB_UNICASTIPADDRESS_ROW>,
    bypass_count: usize,
    server_routes: Vec<bool>,
    default_route: Option<(u32, u32)>,
    network_changed: bool,
    journal: PathBuf,
}
impl Routes {
    pub fn setup(
        name: &str,
        gateway: IpAddr,
        bypass: &[IpCidr],
        user_bypass: &[IpCidr],
        journal: PathBuf,
    ) -> Result<Self, String> {
        let alias: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        let mut luid = NET_LUID_LH::default();
        status(
            unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) },
            "Finding the Wintun adapter",
        )?;
        let mut tunnel_index = 0;
        status(
            unsafe { ConvertInterfaceLuidToIndex(&luid, &mut tunnel_index) },
            "Finding the Wintun interface index",
        )?;
        remove_legacy_default_route(tunnel_index, gateway)?;
        let mut original = Vec::new();
        for network in bypass {
            let ip = network.first_address();
            let bits = network.network_length();
            original.push((ip, bits, best(ip)?));
        }
        let mut guid = windows_sys::core::GUID::from_u128(0);
        status(
            unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) },
            "Finding the Wintun adapter GUID",
        )?;
        let mut result = Self {
            entries: Vec::new(),
            ipv6: None,
            bypass_count: 0,
            server_routes: Vec::new(),
            default_route: physical_default().map(default_identity),
            network_changed: false,
            journal,
        };
        for (ip, bits, route) in original {
            // An existing route with this prefix already covers the bypass.
            if route.DestinationPrefix.PrefixLength == bits {
                continue;
            }
            let mut item = MIB_IPFORWARD_ROW2::default();
            unsafe { InitializeIpForwardEntry(&mut item) };
            item.InterfaceLuid = route.InterfaceLuid;
            item.InterfaceIndex = route.InterfaceIndex;
            item.NextHop = route.NextHop;
            item.DestinationPrefix.Prefix = sock(ip);
            item.DestinationPrefix.PrefixLength = bits;
            item.Metric = 1;
            result.add(item)?;
            result
                .server_routes
                .push(bits == 32 && !user_bypass.iter().any(|entry| entry.contains(&ip)));
        }
        result.bypass_count = result.entries.len();
        let mut ipv6 = MIB_UNICASTIPADDRESS_ROW::default();
        unsafe { InitializeUnicastIpAddressEntry(&mut ipv6) };
        ipv6.InterfaceLuid = luid;
        ipv6.InterfaceIndex = tunnel_index;
        ipv6.Address = sock("fdfe:dcba:9876::1".parse().unwrap());
        ipv6.OnLinkPrefixLength = 126;
        status(
            unsafe { CreateUnicastIpAddressEntry(&ipv6) },
            "Configuring tunnel IPv6 address",
        )?;
        result.ipv6 = Some(ipv6);
        result.save_journal()?;
        let mut dns: Vec<u16> = "172.31.255.1".encode_utf16().chain(Some(0)).collect();
        let settings = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            Flags: DNS_SETTING_NAMESERVER as u64,
            NameServer: dns.as_mut_ptr(),
            ..Default::default()
        };
        status(
            unsafe { SetInterfaceDnsSettings(guid, &settings) },
            "Configuring tunnel DNS",
        )?;
        for (ip, prefix, gateway) in [
            (
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                1,
                IpAddr::V4(Ipv4Addr::new(172, 31, 255, 1)),
            ),
            (
                IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)),
                1,
                IpAddr::V4(Ipv4Addr::new(172, 31, 255, 1)),
            ),
            (
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                1,
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            ),
            (
                IpAddr::V6("8000::".parse().unwrap()),
                1,
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            ),
        ] {
            let mut item = MIB_IPFORWARD_ROW2::default();
            unsafe { InitializeIpForwardEntry(&mut item) };
            item.InterfaceLuid = luid;
            item.InterfaceIndex = tunnel_index;
            item.DestinationPrefix.Prefix = sock(ip);
            item.DestinationPrefix.PrefixLength = prefix;
            item.NextHop = sock(gateway);
            item.Metric = 1;
            result.add(item)?;
        }
        verify(name)?;
        Ok(result)
    }
    fn add(&mut self, route: MIB_IPFORWARD_ROW2) -> Result<(), String> {
        status(
            unsafe { CreateIpForwardEntry2(&route) },
            "Adding a network route",
        )?;
        let mut current = route;
        if let Err(error) = status(
            unsafe { GetIpForwardEntry2(&mut current) },
            "Reading the installed route",
        ) {
            unsafe {
                DeleteIpForwardEntry2(&route);
            }
            return Err(error);
        }
        self.entries.push(current);
        self.save_journal()
    }

    fn save_journal(&self) -> Result<(), String> {
        if self.entries.is_empty() && self.ipv6.is_none() {
            return remove_journal(&self.journal);
        }
        let routes = self
            .entries
            .iter()
            .map(route_record)
            .collect::<Result<Vec<_>, _>>()?;
        let ipv6_index = self.ipv6.as_ref().map(|row| row.InterfaceIndex);
        let ipv6_luid = self
            .ipv6
            .as_ref()
            .map(|row| unsafe { row.InterfaceLuid.Value });
        let bytes = serde_json::to_vec(&serde_json::json!({"version": 1, "routes": routes, "ipv6_index": ipv6_index, "ipv6_luid": ipv6_luid}))
            .map_err(|error| error.to_string())?;
        let temporary = self
            .journal
            .with_extension(format!("tmp-{:016x}", rand::random::<u64>()));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
            .map_err(|error| format!("Could not record tunnel routes: {error}"))?;
        if let Err(error) = file.write_all(&bytes).and_then(|_| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(&temporary);
            return Err(format!("Could not record tunnel routes: {error}"));
        }
        drop(file);
        let source: Vec<u16> = temporary.as_os_str().encode_wide().chain(Some(0)).collect();
        let destination: Vec<u16> = self
            .journal
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();
        use windows_sys::Win32::Storage::FileSystem::{
            MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
        };
        if unsafe {
            MoveFileExW(
                source.as_ptr(),
                destination.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        } == 0
        {
            let error = std::io::Error::last_os_error();
            let _ = fs::remove_file(&temporary);
            return Err(format!("Could not record tunnel routes: {error}"));
        }
        Ok(())
    }

    pub fn refresh_disconnected_bypasses(&mut self) -> Result<(), String> {
        let Some(default) = physical_default() else {
            return Ok(());
        };
        let current_default = Some(default_identity(default));
        if self.default_route != current_default {
            self.default_route = current_default;
            self.network_changed = true;
        }
        for index in 0..self.bypass_count {
            let old = self.entries[index];
            if unsafe { old.DestinationPrefix.Prefix.si_family } != AF_INET
                || (interface_connected(old.InterfaceIndex)
                    && !(self.network_changed && self.server_routes[index]))
            {
                continue;
            }
            let mut candidate = MIB_IPFORWARD_ROW2::default();
            let mut source = SOCKADDR_INET::default();
            if unsafe {
                GetBestRoute2(
                    &default.InterfaceLuid,
                    default.InterfaceIndex,
                    ptr::null(),
                    &old.DestinationPrefix.Prefix,
                    0,
                    &mut candidate,
                    &mut source,
                )
            } != 0
            {
                continue;
            }
            if old.InterfaceIndex == candidate.InterfaceIndex
                && unsafe {
                    old.NextHop.Ipv4.sin_addr.S_un.S_addr
                        == candidate.NextHop.Ipv4.sin_addr.S_un.S_addr
                }
            {
                continue;
            }
            let mut replacement = MIB_IPFORWARD_ROW2::default();
            unsafe { InitializeIpForwardEntry(&mut replacement) };
            replacement.InterfaceLuid = candidate.InterfaceLuid;
            replacement.InterfaceIndex = candidate.InterfaceIndex;
            replacement.NextHop = candidate.NextHop;
            replacement.DestinationPrefix = old.DestinationPrefix;
            replacement.Metric = 1;
            if unsafe { CreateIpForwardEntry2(&replacement) } != 0 {
                continue;
            }
            if unsafe { GetIpForwardEntry2(&mut replacement) } != 0 {
                unsafe {
                    DeleteIpForwardEntry2(&replacement);
                }
                continue;
            }
            self.entries.push(replacement);
            if let Err(error) = self.save_journal() {
                self.entries.pop();
                let removed = unsafe { DeleteIpForwardEntry2(&replacement) };
                if !matches!(removed, 0 | 2 | 1168) {
                    self.entries.push(replacement);
                }
                return Err(error);
            }
            let removed = unsafe { DeleteIpForwardEntry2(&old) };
            self.entries[index] = replacement;
            self.entries.pop();
            if !matches!(removed, 0 | 2 | 1168) {
                self.entries.push(old);
            }
            self.save_journal()?;
        }
        Ok(())
    }

    fn cleanup_inner(&mut self) -> Result<(), String> {
        let mut errors = Vec::new();
        self.entries.retain(|entry| {
            let code = unsafe { DeleteIpForwardEntry2(entry) };
            if matches!(code, 0 | 2 | 1168) {
                false
            } else {
                errors.push(format!(
                    "route: {}",
                    std::io::Error::from_raw_os_error(code as i32)
                ));
                true
            }
        });
        if let Some(ipv6) = self.ipv6 {
            let code = unsafe { DeleteUnicastIpAddressEntry(&ipv6) };
            if matches!(code, 0 | 2 | 1168) {
                self.ipv6 = None;
            } else {
                errors.push(format!(
                    "IPv6 address: {}",
                    std::io::Error::from_raw_os_error(code as i32)
                ));
            }
        }
        if let Err(error) = self.save_journal() {
            errors.push(error);
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "Could not clean up tunnel configuration: {}",
                errors.join(", ")
            ))
        }
    }

    pub fn cleanup(mut self) -> Result<(), String> {
        self.cleanup_inner()
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        if let Err(error) = self.cleanup_inner() {
            eprintln!("Foxray route cleanup failed: {error}");
        }
    }
}

fn remove_legacy_default_route(interface_index: u32, gateway: IpAddr) -> Result<(), String> {
    let mut table = ptr::null_mut();
    status(
        unsafe { GetIpForwardTable2(AF_INET, &mut table) },
        "Reading routes for the Foxray adapter",
    )?;
    let count = unsafe { (*table).NumEntries } as usize;
    let entries = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), count) };
    let stale: Vec<_> = entries
        .iter()
        .filter(|route| {
            route.InterfaceIndex == interface_index
                && route.DestinationPrefix.PrefixLength == 0
                && address(route.DestinationPrefix.Prefix)
                    .is_ok_and(|(destination, _)| destination.is_unspecified())
                && address(route.NextHop).is_ok_and(|(next_hop, _)| next_hop == gateway)
        })
        .copied()
        .collect();
    unsafe { FreeMibTable(table.cast()) };

    for route in stale {
        let code = unsafe { DeleteIpForwardEntry2(&route) };
        if !matches!(code, 0 | 2 | 1168) {
            return Err(format!(
                "Removing a stale Foxray default route: {}",
                std::io::Error::from_raw_os_error(code as i32)
            ));
        }
    }
    Ok(())
}

fn address(value: SOCKADDR_INET) -> Result<(IpAddr, u32), String> {
    match unsafe { value.si_family } {
        AF_INET => Ok((
            IpAddr::V4(Ipv4Addr::from(unsafe {
                value.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()
            })),
            0,
        )),
        AF_INET6 => Ok((
            IpAddr::V6(Ipv6Addr::from(unsafe { value.Ipv6.sin6_addr.u.Byte })),
            unsafe { value.Ipv6.Anonymous.sin6_scope_id },
        )),
        _ => Err("Unsupported route address family".into()),
    }
}

fn route_record(route: &MIB_IPFORWARD_ROW2) -> Result<serde_json::Value, String> {
    let (destination, _) = address(route.DestinationPrefix.Prefix)?;
    let (gateway, scope) = address(route.NextHop)?;
    Ok(
        serde_json::json!({"interface": route.InterfaceIndex, "luid": unsafe { route.InterfaceLuid.Value }, "destination": destination.to_string(), "prefix": route.DestinationPrefix.PrefixLength, "gateway": gateway.to_string(), "scope": scope, "metric": route.Metric, "protocol": route.Protocol}),
    )
}

fn remove_journal(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("Could not remove the tunnel route record: {error}")),
    }
}

pub fn recover_stale(path: &Path) -> Result<(), String> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(format!(
                "Could not read the previous tunnel route record: {error}"
            ));
        }
    };
    if bytes.len() > 131_072 {
        return Err("The previous tunnel route record is too large.".into());
    }
    let document: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|_| "The previous tunnel route record is invalid.")?;
    if document["version"].as_u64() != Some(1) {
        return Err("The previous tunnel route record has an unknown version.".into());
    }
    let records = document["routes"]
        .as_array()
        .ok_or("The previous tunnel route record is invalid.")?;
    let mut routes = Vec::new();
    for record in records {
        let number = |name: &str| {
            record[name]
                .as_u64()
                .and_then(|value| u32::try_from(value).ok())
                .ok_or("Invalid recorded route")
        };
        let destination: IpAddr = record["destination"]
            .as_str()
            .ok_or("Invalid recorded route")?
            .parse()
            .map_err(|_| "Invalid recorded route")?;
        let gateway: IpAddr = record["gateway"]
            .as_str()
            .ok_or("Invalid recorded route")?
            .parse()
            .map_err(|_| "Invalid recorded route")?;
        let prefix = number("prefix")?;
        if destination.is_ipv4() != gateway.is_ipv4()
            || prefix > if destination.is_ipv4() { 32 } else { 128 }
        {
            return Err("Invalid recorded route".into());
        }
        let mut row = MIB_IPFORWARD_ROW2::default();
        unsafe { InitializeIpForwardEntry(&mut row) };
        row.InterfaceIndex = number("interface")?;
        if row.InterfaceIndex == 0 {
            return Err("Invalid recorded interface".into());
        }
        row.DestinationPrefix.Prefix = sock(destination);
        row.DestinationPrefix.PrefixLength = prefix as u8;
        row.NextHop = sock(gateway);
        if gateway.is_ipv6() {
            row.NextHop.Ipv6.Anonymous.sin6_scope_id = number("scope")?;
        }
        routes.push((
            row,
            number("metric")?,
            record["protocol"]
                .as_i64()
                .ok_or("Invalid recorded route")?,
            record["luid"].as_u64().ok_or("Invalid recorded route")?,
        ));
    }
    let ipv6_index = match &document["ipv6_index"] {
        serde_json::Value::Null => None,
        value => Some(
            value
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .filter(|n| *n != 0)
                .ok_or("Invalid recorded tunnel interface")?,
        ),
    };
    let ipv6_luid = match &document["ipv6_luid"] {
        serde_json::Value::Null if ipv6_index.is_none() => None,
        value => Some(value.as_u64().ok_or("Invalid recorded tunnel interface")?),
    };
    for (mut row, metric, protocol, luid) in routes {
        let result = unsafe { GetIpForwardEntry2(&mut row) };
        if matches!(result, 2 | 1168) {
            continue;
        }
        status(result, "Reading a previous tunnel route")?;
        if row.Metric == metric
            && i64::from(row.Protocol) == protocol
            && unsafe { row.InterfaceLuid.Value } == luid
        {
            let result = unsafe { DeleteIpForwardEntry2(&row) };
            if !matches!(result, 0 | 2 | 1168) {
                status(result, "Removing a previous tunnel route")?;
            }
        }
    }
    if let Some(index) = ipv6_index {
        let mut current_luid = NET_LUID_LH::default();
        let lookup = unsafe { ConvertInterfaceIndexToLuid(index, &mut current_luid) };
        if lookup != 0 || Some(unsafe { current_luid.Value }) != ipv6_luid {
            return remove_journal(path);
        }
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        unsafe { InitializeUnicastIpAddressEntry(&mut row) };
        row.InterfaceIndex = index;
        row.Address = sock("fdfe:dcba:9876::1".parse().unwrap());
        let result = unsafe { DeleteUnicastIpAddressEntry(&row) };
        if !matches!(result, 0 | 2 | 1168) {
            status(result, "Removing a previous tunnel address")?;
        }
    }
    remove_journal(path)
}

fn interface_row(index: u32) -> Option<MIB_IPINTERFACE_ROW> {
    let mut row = MIB_IPINTERFACE_ROW::default();
    unsafe { InitializeIpInterfaceEntry(&mut row) };
    row.Family = AF_INET;
    row.InterfaceIndex = index;
    (unsafe { GetIpInterfaceEntry(&mut row) } == 0).then_some(row)
}

fn interface_connected(index: u32) -> bool {
    interface_row(index).is_some_and(|row| row.Connected)
}

fn physical_default() -> Option<MIB_IPFORWARD_ROW2> {
    let mut table = ptr::null_mut();
    if unsafe { GetIpForwardTable2(AF_INET, &mut table) } != 0 || table.is_null() {
        return None;
    }
    let count = unsafe { (*table).NumEntries } as usize;
    let entries = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), count) };
    let mut chosen = None;
    let mut best_metric = u64::MAX;
    for route in entries {
        if route.DestinationPrefix.PrefixLength != 0 {
            continue;
        }
        if let Some(interface) = interface_row(route.InterfaceIndex).filter(|row| row.Connected) {
            let metric = u64::from(route.Metric) + u64::from(interface.Metric);
            if metric < best_metric {
                best_metric = metric;
                chosen = Some(*route);
            }
        }
    }
    unsafe {
        FreeMibTable(table.cast());
    }
    chosen
}

pub fn physical_interface() -> Option<u32> {
    physical_default().map(|route| route.InterfaceIndex)
}

pub fn physical_fingerprint() -> Option<(u32, u32)> {
    physical_default().map(default_identity)
}

fn default_identity(route: MIB_IPFORWARD_ROW2) -> (u32, u32) {
    (route.InterfaceIndex, unsafe {
        route.NextHop.Ipv4.sin_addr.S_un.S_addr
    })
}

pub fn route_fingerprint(ip: IpAddr) -> Option<(u32, IpAddr, IpAddr)> {
    let (route, source) = best_with_source(ip).ok()?;
    let gateway = match unsafe { route.NextHop.si_family } {
        AF_INET => IpAddr::V4(Ipv4Addr::from(unsafe {
            route.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()
        })),
        AF_INET6 => IpAddr::V6(Ipv6Addr::from(unsafe {
            route.NextHop.Ipv6.sin6_addr.u.Byte
        })),
        _ => return None,
    };
    Some((route.InterfaceIndex, gateway, source))
}
pub fn interface_index(name: &str) -> Result<u32, String> {
    let alias: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let mut luid = NET_LUID_LH::default();
    status(
        unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) },
        "Finding the Wintun adapter",
    )?;
    let mut index = 0;
    status(
        unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) },
        "Finding the Wintun interface index",
    )?;
    Ok(index)
}

pub fn verify(name: &str) -> Result<(), String> {
    let index = interface_index(name)?;
    let expected = [
        (AF_INET, "0.0.0.0", "172.31.255.1"),
        (AF_INET, "128.0.0.0", "172.31.255.1"),
        (AF_INET6, "::", "::"),
        (AF_INET6, "8000::", "::"),
    ];
    for (family, destination, gateway) in expected {
        let destination: IpAddr = destination.parse().unwrap();
        let gateway: IpAddr = gateway.parse().unwrap();
        let mut table = ptr::null_mut();
        status(
            unsafe { GetIpForwardTable2(family, &mut table) },
            "Checking the Windows tunnel routes",
        )?;
        let count = unsafe { (*table).NumEntries } as usize;
        let entries = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), count) };
        let installed = entries.iter().any(|route| {
            route.InterfaceIndex == index
                && route.DestinationPrefix.PrefixLength == 1
                && address(route.DestinationPrefix.Prefix)
                    .is_ok_and(|(address, _)| address == destination)
                && address(route.NextHop).is_ok_and(|(address, _)| address == gateway)
        });
        unsafe { FreeMibTable(table.cast()) };
        if !installed {
            return Err(format!(
                "The Windows tunnel route {destination}/1 via {gateway} is missing"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader, Write},
        process::{Child, Command, Stdio},
        time::Duration,
    };

    #[test]
    fn route_records_preserve_addresses_and_identity() {
        let mut row = MIB_IPFORWARD_ROW2::default();
        row.InterfaceIndex = 42;
        row.InterfaceLuid.Value = 0x1234;
        row.DestinationPrefix.Prefix = sock("192.0.2.0".parse().unwrap());
        row.DestinationPrefix.PrefixLength = 24;
        row.NextHop = sock("192.0.2.1".parse().unwrap());
        row.Metric = 7;
        row.Protocol = 3;
        let record = route_record(&row).unwrap();
        assert_eq!(record["destination"], "192.0.2.0");
        assert_eq!(record["gateway"], "192.0.2.1");
        assert_eq!(record["interface"], 42);
        assert_eq!(record["luid"], 0x1234);
        assert_eq!(record["metric"], 7);
        assert_eq!(record["protocol"], 3);
    }

    #[test]
    fn route_fingerprint_includes_the_selected_source_address() {
        let destination = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let (index, _, source) = route_fingerprint(destination)
            .expect("Windows should select an interface for the test destination");
        assert_ne!(index, 0);
        assert!(!source.is_unspecified());
    }

    #[test]
    fn recovery_removes_empty_records_and_preserves_invalid_ones() {
        let dir =
            std::env::temp_dir().join(format!("foxray-route-test-{:016x}", rand::random::<u64>()));
        fs::create_dir(&dir).unwrap();
        let file = dir.join("routes.json");
        fs::write(
            &file,
            br#"{"version":1,"routes":[],"ipv6_index":null,"ipv6_luid":null}"#,
        )
        .unwrap();
        recover_stale(&file).unwrap();
        assert!(!file.exists());
        fs::write(&file, b"invalid").unwrap();
        assert!(recover_stale(&file).is_err());
        assert!(file.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    struct ChildGuard {
        child: Child,
        journal: PathBuf,
    }
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            let _ = recover_stale(&self.journal);
            if let Some(dir) = self.journal.parent() {
                let _ = fs::remove_dir_all(dir);
            }
        }
    }

    #[test]
    #[ignore = "temporarily changes Windows routes and requires administrator access"]
    fn route_holder_child() {
        let journal = PathBuf::from(
            std::env::var_os("FOXRAY_TEST_ROUTE_JOURNAL").expect("Missing test journal"),
        );
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut config = tun::Configuration::default();
            let dll = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("assets/wintun/wintun.dll");
            config
                .tun_name("FoxrayCI")
                .address(Ipv4Addr::new(172, 31, 255, 2))
                .netmask(Ipv4Addr::new(255, 255, 255, 252))
                .mtu(1500)
                .up()
                .platform_config(|platform| {
                    platform.wintun_file(dll);
                });
            let device =
                tun::create_as_async(&config).expect("Could not create Wintun test adapter");
            let name = tun::AbstractDevice::tun_name(&*device).unwrap();
            let bypass = ["8.8.8.8/32".parse::<IpCidr>().unwrap()];
            let mut routes = Routes::setup(
                &name,
                Ipv4Addr::new(172, 31, 255, 1).into(),
                &bypass,
                &[],
                journal,
            )
            .expect("Could not set up test routes");
            routes
                .refresh_disconnected_bypasses()
                .expect("Could not check physical routes");
            println!("FOXRAY_ROUTES_READY");
            std::io::stdout().flush().unwrap();
            std::thread::sleep(Duration::from_secs(60));
        });
    }

    #[test]
    #[ignore = "temporarily changes Windows routes and requires administrator access"]
    fn routes_clean_up_when_setup_is_dropped() {
        let original = best("8.8.8.8".parse().unwrap()).expect("No baseline route");
        let dir =
            std::env::temp_dir().join(format!("foxray-route-drop-{:016x}", rand::random::<u64>()));
        fs::create_dir(&dir).unwrap();
        let journal = dir.join("routes.json");
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let dll = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("assets/wintun/wintun.dll");
            let mut config = tun::Configuration::default();
            config
                .tun_name("FoxrayDropCI")
                .address(Ipv4Addr::new(172, 31, 255, 2))
                .destination(Ipv4Addr::new(172, 31, 255, 1))
                .netmask(Ipv4Addr::new(255, 255, 255, 252))
                .mtu(1500)
                .up()
                .platform_config(|platform| {
                    platform.wintun_file(dll);
                });
            let device =
                tun::create_as_async(&config).expect("Could not create Wintun test adapter");
            let name = tun::AbstractDevice::tun_name(&*device).unwrap();
            let tunnel_index = interface_index(&name).unwrap();
            let bypass = ["8.8.8.8/32".parse::<IpCidr>().unwrap()];
            let routes = Routes::setup(
                &name,
                Ipv4Addr::new(172, 31, 255, 1).into(),
                &bypass,
                &[],
                journal.clone(),
            )
            .expect("Could not set up temporary tunnel routes");
            assert_ne!(
                best("1.1.1.1".parse().unwrap()).unwrap().InterfaceIndex,
                original.InterfaceIndex
            );
            assert_eq!(
                best("8.8.8.8".parse().unwrap()).unwrap().InterfaceIndex,
                original.InterfaceIndex,
                "The VPN endpoint bypass was captured from the stale Wintun route"
            );
            drop(routes);
            let mut table = ptr::null_mut();
            status(
                unsafe { GetIpForwardTable2(AF_INET, &mut table) },
                "Reading restored routes",
            )
            .expect("Could not inspect restored routes");
            let count = unsafe { (*table).NumEntries } as usize;
            let entries = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), count) };
            let original_route_present = entries
                .iter()
                .any(|entry| route_record(entry).ok() == route_record(&original).ok());
            let remaining_tunnel_routes: Vec<_> = entries
                .iter()
                .filter(|entry| entry.InterfaceIndex == tunnel_index)
                .filter_map(|entry| route_record(entry).ok())
                .collect();
            unsafe { FreeMibTable(table.cast()) };
            assert!(original_route_present, "The original route was removed");
            assert!(
                !journal.exists(),
                "Route cleanup left a recovery journal: {}",
                fs::read_to_string(&journal).unwrap_or_default()
            );
            assert!(
                remaining_tunnel_routes
                    .iter()
                    .all(|route| !matches!(route["prefix"].as_u64(), Some(0 | 1))),
                "Foxray routes remained after cleanup: {remaining_tunnel_routes:?}"
            );
            assert_ne!(
                best("1.1.1.1".parse().unwrap()).unwrap().InterfaceIndex,
                tunnel_index,
                "A Foxray route remained active after cleanup"
            );
            drop(device);
        });
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    #[ignore = "temporarily changes Windows routes and requires administrator access"]
    fn routes_recover_after_forced_exit() {
        let original = best("1.1.1.1".parse().unwrap()).expect("No baseline route");
        let original_bypass = best("8.8.8.8".parse().unwrap()).expect("No baseline bypass route");
        let dir = std::env::temp_dir().join(format!(
            "foxray-route-integration-{:016x}",
            rand::random::<u64>()
        ));
        fs::create_dir(&dir).unwrap();
        let journal = dir.join("routes.json");
        let mut child = ChildGuard {
            child: Command::new(std::env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    "windows_routes::tests::route_holder_child",
                    "--nocapture",
                ])
                .env("FOXRAY_TEST_ROUTE_JOURNAL", &journal)
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap(),
            journal: journal.clone(),
        };
        let stdout = child.child.stdout.take().unwrap();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let ready = BufReader::new(stdout)
                .lines()
                .any(|line| line.is_ok_and(|line| line.contains("FOXRAY_ROUTES_READY")));
            let _ = tx.send(ready);
        });
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(45)),
            Ok(true),
            "Tunnel helper did not start"
        );
        let active = best("1.1.1.1".parse().unwrap()).expect("Tunnel route missing");
        assert_ne!(active.InterfaceIndex, original.InterfaceIndex);
        child.child.kill().unwrap();
        child.child.wait().unwrap();
        recover_stale(&journal).expect("Could not recover routes after forced termination");
        let restored = best("1.1.1.1".parse().unwrap()).expect("Original route missing");
        assert_eq!(restored.InterfaceIndex, original.InterfaceIndex);
        let restored_bypass =
            best("8.8.8.8".parse().unwrap()).expect("Original bypass route missing");
        assert_eq!(
            restored_bypass.InterfaceIndex,
            original_bypass.InterfaceIndex
        );
        assert_eq!(
            restored_bypass.DestinationPrefix.PrefixLength,
            original_bypass.DestinationPrefix.PrefixLength
        );
        assert!(!journal.exists());
    }
}
