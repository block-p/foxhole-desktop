use cidr::IpCidr;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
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
    Ok(route)
}

pub struct Routes {
    entries: Vec<MIB_IPFORWARD_ROW2>,
    ipv6: Option<MIB_UNICASTIPADDRESS_ROW>,
    bypass_count: usize,
}
impl Routes {
    pub fn setup(name: &str, bypass: &[IpCidr]) -> Result<Self, String> {
        let mut original = Vec::new();
        for network in bypass {
            let (ip, bits) = network
                .to_string()
                .split_once('/')
                .ok_or("Invalid bypass network")
                .and_then(|(ip, bits)| {
                    Ok((
                        ip.parse::<IpAddr>().map_err(|_| "Invalid bypass address")?,
                        bits.parse::<u8>().map_err(|_| "Invalid bypass prefix")?,
                    ))
                })?;
            original.push((ip, bits, best(ip)?));
        }
        let alias: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        let mut luid = NET_LUID_LH::default();
        status(
            unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) },
            "Finding the Wintun adapter",
        )?;
        let mut guid = windows_sys::core::GUID::from_u128(0);
        status(
            unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) },
            "Finding the Wintun adapter GUID",
        )?;
        let mut result = Self {
            entries: Vec::new(),
            ipv6: None,
            bypass_count: 0,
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
        }
        result.bypass_count = result.entries.len();
        let mut ipv6 = MIB_UNICASTIPADDRESS_ROW::default();
        unsafe { InitializeUnicastIpAddressEntry(&mut ipv6) };
        ipv6.InterfaceLuid = luid;
        ipv6.Address = sock("fdfe:dcba:9876::1".parse().unwrap());
        ipv6.OnLinkPrefixLength = 126;
        status(
            unsafe { CreateUnicastIpAddressEntry(&ipv6) },
            "Configuring tunnel IPv6 address",
        )?;
        result.ipv6 = Some(ipv6);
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
        self.entries.push(route);
        Ok(())
    }

    pub fn refresh_disconnected_bypasses(&mut self) {
        let Some(default) = physical_default() else { return; };
        for index in 0..self.bypass_count {
            let old = self.entries[index];
            if unsafe { old.DestinationPrefix.Prefix.si_family } != AF_INET
                || interface_connected(old.InterfaceIndex)
            {
                continue;
            }
            let mut candidate = MIB_IPFORWARD_ROW2::default();
            let mut source = SOCKADDR_INET::default();
            if unsafe { GetBestRoute2(&default.InterfaceLuid, default.InterfaceIndex, ptr::null(), &old.DestinationPrefix.Prefix, 0, &mut candidate, &mut source) } != 0 {
                continue;
            }
            let mut replacement = MIB_IPFORWARD_ROW2::default();
            unsafe { InitializeIpForwardEntry(&mut replacement) };
            replacement.InterfaceLuid = candidate.InterfaceLuid;
            replacement.InterfaceIndex = candidate.InterfaceIndex;
            replacement.NextHop = candidate.NextHop;
            replacement.DestinationPrefix = old.DestinationPrefix;
            replacement.Metric = 1;
            if unsafe { CreateIpForwardEntry2(&replacement) } != 0 { continue; }
            let removed = unsafe { DeleteIpForwardEntry2(&old) };
            self.entries[index] = replacement;
            if !matches!(removed, 0 | 2 | 1168) { self.entries.push(old); }
        }
    }

    pub fn cleanup(mut self) -> Result<(), String> {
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
        if errors.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "Could not clean up tunnel configuration: {}",
                errors.join(", ")
            ))
        }
    }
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
    if unsafe { GetIpForwardTable2(AF_INET, &mut table) } != 0 || table.is_null() { return None; }
    let count = unsafe { (*table).NumEntries } as usize;
    let entries = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), count) };
    let mut chosen = None;
    let mut best_metric = u64::MAX;
    for route in entries {
        if route.DestinationPrefix.PrefixLength != 0 { continue; }
        if let Some(interface) = interface_row(route.InterfaceIndex).filter(|row| row.Connected) {
            let metric = u64::from(route.Metric) + u64::from(interface.Metric);
            if metric < best_metric { best_metric = metric; chosen = Some(*route); }
        }
    }
    unsafe { FreeMibTable(table.cast()); }
    chosen
}

pub fn route_fingerprint(ip: IpAddr) -> Option<(u32, u32)> {
    let route = best(ip).ok()?;
    if unsafe { route.NextHop.si_family } != AF_INET { return None; }
    Some((route.InterfaceIndex, unsafe { route.NextHop.Ipv4.sin_addr.S_un.S_addr }))
}
impl Drop for Routes {
    fn drop(&mut self) {
        for entry in self.entries.iter().rev() {
            unsafe {
                DeleteIpForwardEntry2(entry);
            }
        }
        if let Some(ipv6) = self.ipv6.take() {
            unsafe {
                DeleteUnicastIpAddressEntry(&ipv6);
            }
        }
    }
}

pub fn verify(name: &str) -> Result<(), String> {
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
    for ip in ["1.1.1.1", "2606:4700:4700::1111"] {
        let route = best(ip.parse().unwrap())?;
        if route.InterfaceIndex != index {
            return Err(format!(
                "The system route for {ip} does not use the VPN tunnel"
            ));
        }
    }
    Ok(())
}
