use cidr::IpCidr;
use std::{net::{IpAddr, SocketAddr}, os::windows::ffi::OsStrExt, ptr};
use windows_sys::{
    Win32::{
        Foundation::HANDLE,
        NetworkManagement::{
            IpHelper::ConvertInterfaceAliasToLuid, Ndis::NET_LUID_LH, WindowsFilteringPlatform::*,
        },
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
    core::GUID,
};

fn check(code: u32, context: &str) -> Result<(), String> {
    if code == 0 {
        Ok(())
    } else {
        Err(format!(
            "{context}: {}",
            std::io::Error::from_raw_os_error(code as i32)
        ))
    }
}

pub struct KillSwitch {
    engine: HANDLE,
    block_all: bool,
    active: bool,
}
impl KillSwitch {
    pub fn install(interface: &str, bypass: &[IpCidr], vpn_endpoints: &[SocketAddr]) -> Result<Self, String> {
        Self::install_policy(interface, bypass, vpn_endpoints, true)
    }

    pub fn install_dns_protection(interface: &str) -> Result<Self, String> {
        Self::install_policy(interface, &[], &[], false)
    }

    fn install_policy(interface: &str, bypass: &[IpCidr], vpn_endpoints: &[SocketAddr], block_all: bool) -> Result<Self, String> {
        let session = FWPM_SESSION0 { flags: if block_all { 0 } else { FWPM_SESSION_FLAG_DYNAMIC }, ..Default::default() };
        let mut engine = ptr::null_mut();
        check(
            unsafe {
                FwpmEngineOpen0(
                    ptr::null(),
                    RPC_C_AUTHN_WINNT,
                    ptr::null(),
                    &session,
                    &mut engine,
                )
            },
            "Opening the Windows firewall",
        )?;
        let mut guard = Self { engine, block_all, active: false };
        check(
            unsafe { FwpmTransactionBegin0(engine, 0) },
            "Starting a firewall transaction",
        )?;
        let result = guard.configure(interface, bypass, vpn_endpoints, block_all);
        if let Err(error) = result {
            unsafe {
                FwpmTransactionAbort0(engine);
            }
            return Err(error);
        }
        check(
            unsafe { FwpmTransactionCommit0(engine) },
            "Activating the Windows VPN firewall policy",
        )?;
        guard.active = true;
        Ok(guard)
    }

    fn configure(&self, interface: &str, bypass: &[IpCidr], vpn_endpoints: &[SocketAddr], block_all: bool) -> Result<(), String> {
        if block_all {
            cleanup_static_policy_objects(self.engine)?;
        }
        let provider_key = provider_key();
        let sublayer_key = if block_all { sublayer_key() } else { GUID::from_u128(rand::random::<u128>()) };
        let mut name: Vec<u16> = "Foxray VPN Kill Switch"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let mut sublayer = FWPM_SUBLAYER0 {
            subLayerKey: sublayer_key,
            providerKey: if block_all { &provider_key as *const _ as *mut _ } else { ptr::null_mut() },
            weight: u16::MAX,
            ..Default::default()
        };
        sublayer.displayData.name = name.as_mut_ptr();
        if block_all {
            let mut provider_name: Vec<u16> = "Foxray VPN Kill Switch".encode_utf16().chain(Some(0)).collect();
            let mut provider = FWPM_PROVIDER0 { providerKey: provider_key, ..Default::default() };
            provider.displayData.name = provider_name.as_mut_ptr();
            check(unsafe { FwpmProviderAdd0(self.engine, &provider, ptr::null_mut()) }, "Creating the firewall provider")?;
        }
        check(
            unsafe { FwpmSubLayerAdd0(self.engine, &sublayer, ptr::null_mut()) },
            "Creating the firewall policy",
        )?;
        let alias: Vec<u16> = interface.encode_utf16().chain(Some(0)).collect();
        let mut luid = NET_LUID_LH::default();
        check(
            unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) },
            "Finding the VPN interface for the firewall",
        )?;
        let mut luid_value = unsafe { luid.Value };
        let exe = std::env::current_exe().map_err(|error| error.to_string())?;
        let path: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut app_id: *mut FWP_BYTE_BLOB = ptr::null_mut();
        check(
            unsafe { FwpmGetAppIdFromFileName0(path.as_ptr(), &mut app_id) },
            "Identifying Foxray in the firewall",
        )?;
        let result = (|| {
            if !block_all {
                for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
                    for port in [53u16, 853] {
                        let port_condition = || condition(
                            FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, FWP_UINT16,
                            FWP_CONDITION_VALUE0_0 { uint16: port },
                        );
                        self.add(layer, sublayer_key, 0, FWP_ACTION_BLOCK, &mut [port_condition()])?;
                        for exception in [
                            condition(FWPM_CONDITION_FLAGS, FWP_MATCH_FLAGS_ALL_SET, FWP_UINT32,
                                FWP_CONDITION_VALUE0_0 { uint32: FWP_CONDITION_FLAG_IS_LOOPBACK }),
                            condition(FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_MATCH_EQUAL, FWP_UINT64,
                                FWP_CONDITION_VALUE0_0 { uint64: &mut luid_value }),
                            condition(FWPM_CONDITION_ALE_APP_ID, FWP_MATCH_EQUAL, FWP_BYTE_BLOB_TYPE,
                                FWP_CONDITION_VALUE0_0 { byteBlob: app_id }),
                        ] {
                            self.add(layer, sublayer_key, 15, FWP_ACTION_PERMIT,
                                &mut [port_condition(), exception])?;
                        }
                    }
                }
                return Ok(());
            }
            for layer in [
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            ] {
                self.add(layer, sublayer_key, 0, FWP_ACTION_BLOCK, &mut [])?;
                let mut local = condition(
                    FWPM_CONDITION_FLAGS,
                    FWP_MATCH_FLAGS_ALL_SET,
                    FWP_UINT32,
                    FWP_CONDITION_VALUE0_0 {
                        uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                    },
                );
                self.add(
                    layer,
                    sublayer_key,
                    15,
                    FWP_ACTION_PERMIT,
                    std::slice::from_mut(&mut local),
                )?;
                let mut tun = condition(
                    FWPM_CONDITION_IP_LOCAL_INTERFACE,
                    FWP_MATCH_EQUAL,
                    FWP_UINT64,
                    FWP_CONDITION_VALUE0_0 {
                        uint64: &mut luid_value,
                    },
                );
                self.add(
                    layer,
                    sublayer_key,
                    14,
                    FWP_ACTION_PERMIT,
                    std::slice::from_mut(&mut tun),
                )?;
            }
            for layer in [
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            ] {
                for port in [53u16, 853] {
                    let mut dns = condition(
                        FWPM_CONDITION_IP_REMOTE_PORT,
                        FWP_MATCH_EQUAL,
                        FWP_UINT16,
                        FWP_CONDITION_VALUE0_0 { uint16: port },
                    );
                    self.add(
                        layer,
                        sublayer_key,
                        13,
                        FWP_ACTION_BLOCK,
                        std::slice::from_mut(&mut dns),
                    )?;
                }
            }
            for network in bypass {
                self.allow_bypass(sublayer_key, *network)?;
            }
            if block_all {
                for network in vpn_endpoints {
                    self.allow_app_bypass(sublayer_key, app_id, *network)?;
                }
            }
            self.allow_network_control(sublayer_key)?;
            Ok(())
        })();
        unsafe {
            FwpmFreeMemory0((&mut app_id as *mut *mut FWP_BYTE_BLOB).cast());
        }
        result
    }

    fn allow_network_control(&self, sublayer: GUID) -> Result<(), String> {
        let mut link_local = FWP_V6_ADDR_AND_MASK {
            addr: "fe80::".parse::<std::net::Ipv6Addr>().unwrap().octets(),
            prefixLength: 10,
        };
        let mut multicast = [
            FWP_BYTE_ARRAY16 {
                byteArray16: "ff02::1:2".parse::<std::net::Ipv6Addr>().unwrap().octets(),
            },
            FWP_BYTE_ARRAY16 {
                byteArray16: "ff05::1:3".parse::<std::net::Ipv6Addr>().unwrap().octets(),
            },
        ];
        for (kind, layer, local_port, remote_port) in [
            (0, FWPM_LAYER_ALE_AUTH_CONNECT_V4, 68u16, 67u16),
            (1, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, 68u16, 67u16),
            (2, FWPM_LAYER_ALE_AUTH_CONNECT_V6, 546u16, 547u16),
            (3, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, 546u16, 547u16),
        ] {
            let mut filters = vec![
                condition(
                    FWPM_CONDITION_IP_PROTOCOL,
                    FWP_MATCH_EQUAL,
                    FWP_UINT8,
                    FWP_CONDITION_VALUE0_0 { uint8: 17 },
                ),
                condition(
                    FWPM_CONDITION_IP_LOCAL_PORT,
                    FWP_MATCH_EQUAL,
                    FWP_UINT16,
                    FWP_CONDITION_VALUE0_0 { uint16: local_port },
                ),
                condition(
                    FWPM_CONDITION_IP_REMOTE_PORT,
                    FWP_MATCH_EQUAL,
                    FWP_UINT16,
                    FWP_CONDITION_VALUE0_0 {
                        uint16: remote_port,
                    },
                ),
            ];
            if kind == 0 {
                filters.push(condition(
                    FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    FWP_MATCH_EQUAL,
                    FWP_UINT32,
                    FWP_CONDITION_VALUE0_0 { uint32: u32::MAX },
                ));
                self.add(layer, sublayer, 15, FWP_ACTION_PERMIT, &mut filters)?;
            } else if kind == 2 {
                filters.push(condition(
                    FWPM_CONDITION_IP_LOCAL_ADDRESS,
                    FWP_MATCH_EQUAL,
                    FWP_V6_ADDR_MASK,
                    FWP_CONDITION_VALUE0_0 {
                        v6AddrMask: &mut link_local,
                    },
                ));
                for target in &mut multicast {
                    let mut with_target = filters.clone();
                    with_target.push(condition(
                        FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        FWP_MATCH_EQUAL,
                        FWP_BYTE_ARRAY16_TYPE,
                        FWP_CONDITION_VALUE0_0 {
                            byteArray16: target,
                        },
                    ));
                    self.add(layer, sublayer, 15, FWP_ACTION_PERMIT, &mut with_target)?;
                }
            } else {
                if kind == 3 {
                    filters.push(condition(
                        FWPM_CONDITION_IP_LOCAL_ADDRESS,
                        FWP_MATCH_EQUAL,
                        FWP_V6_ADDR_MASK,
                        FWP_CONDITION_VALUE0_0 {
                            v6AddrMask: &mut link_local,
                        },
                    ));
                    filters.push(condition(
                        FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        FWP_MATCH_EQUAL,
                        FWP_V6_ADDR_MASK,
                        FWP_CONDITION_VALUE0_0 {
                            v6AddrMask: &mut link_local,
                        },
                    ));
                }
                self.add(layer, sublayer, 15, FWP_ACTION_PERMIT, &mut filters)?;
            }
        }
        let mut routers = FWP_BYTE_ARRAY16 {
            byteArray16: "ff02::2".parse::<std::net::Ipv6Addr>().unwrap().octets(),
        };
        for (layer, kind) in [
            (FWPM_LAYER_ALE_AUTH_CONNECT_V6, 133u16),
            (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, 134u16),
            (FWPM_LAYER_ALE_AUTH_CONNECT_V6, 135u16),
            (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, 135u16),
            (FWPM_LAYER_ALE_AUTH_CONNECT_V6, 136u16),
            (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, 136u16),
            (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, 137u16),
        ] {
            let mut filters = vec![
                condition(
                    FWPM_CONDITION_IP_PROTOCOL,
                    FWP_MATCH_EQUAL,
                    FWP_UINT8,
                    FWP_CONDITION_VALUE0_0 { uint8: 58 },
                ),
                condition(
                    FWPM_CONDITION_IP_LOCAL_PORT,
                    FWP_MATCH_EQUAL,
                    FWP_UINT16,
                    FWP_CONDITION_VALUE0_0 { uint16: kind },
                ),
                condition(
                    FWPM_CONDITION_IP_REMOTE_PORT,
                    FWP_MATCH_EQUAL,
                    FWP_UINT16,
                    FWP_CONDITION_VALUE0_0 { uint16: 0 },
                ),
            ];
            if kind == 133 {
                filters.push(condition(
                    FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    FWP_MATCH_EQUAL,
                    FWP_BYTE_ARRAY16_TYPE,
                    FWP_CONDITION_VALUE0_0 {
                        byteArray16: &mut routers,
                    },
                ));
            } else if kind == 134 || kind == 137 {
                filters.push(condition(
                    FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    FWP_MATCH_EQUAL,
                    FWP_V6_ADDR_MASK,
                    FWP_CONDITION_VALUE0_0 {
                        v6AddrMask: &mut link_local,
                    },
                ));
            }
            self.add(layer, sublayer, 15, FWP_ACTION_PERMIT, &mut filters)?;
        }
        Ok(())
    }

    fn allow_bypass(&self, sublayer: GUID, network: IpCidr) -> Result<(), String> {
        let ip = network.first_address();
        let bits = network.network_length();
        match ip {
            IpAddr::V4(ip) => {
                let mut range = FWP_V4_ADDR_AND_MASK {
                    addr: u32::from(ip),
                    mask: u32::MAX.checked_shl((32 - bits) as u32).unwrap_or(0),
                };
                for layer in [
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                ] {
                    let mut condition = condition(
                        FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        FWP_MATCH_EQUAL,
                        FWP_V4_ADDR_MASK,
                        FWP_CONDITION_VALUE0_0 {
                            v4AddrMask: &mut range,
                        },
                    );
                    self.add(
                        layer,
                        sublayer,
                        12,
                        FWP_ACTION_PERMIT,
                        std::slice::from_mut(&mut condition),
                    )?;
                }
            }
            IpAddr::V6(ip) => {
                let mut range = FWP_V6_ADDR_AND_MASK {
                    addr: ip.octets(),
                    prefixLength: bits,
                };
                for layer in [
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                ] {
                    let mut condition = condition(
                        FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        FWP_MATCH_EQUAL,
                        FWP_V6_ADDR_MASK,
                        FWP_CONDITION_VALUE0_0 {
                            v6AddrMask: &mut range,
                        },
                    );
                    self.add(
                        layer,
                        sublayer,
                        12,
                        FWP_ACTION_PERMIT,
                        std::slice::from_mut(&mut condition),
                    )?;
                }
            }
        }
        Ok(())
    }

    fn allow_app_bypass(&self, sublayer: GUID, app_id: *mut FWP_BYTE_BLOB, endpoint: SocketAddr) -> Result<(), String> {
        let network = IpCidr::new_host(endpoint.ip());
        let ip = network.first_address();
        let bits = network.network_length();
        let mut port = condition(
            FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, FWP_UINT16,
            FWP_CONDITION_VALUE0_0 { uint16: endpoint.port() },
        );
        match ip {
            IpAddr::V4(ip) => {
                let mut range = FWP_V4_ADDR_AND_MASK {
                    addr: u32::from(ip),
                    mask: u32::MAX.checked_shl((32 - bits) as u32).unwrap_or(0),
                };
                let mut remote = condition(
                    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, FWP_V4_ADDR_MASK,
                    FWP_CONDITION_VALUE0_0 { v4AddrMask: &mut range },
                );
                let mut app = condition(
                    FWPM_CONDITION_ALE_APP_ID, FWP_MATCH_EQUAL, FWP_BYTE_BLOB_TYPE,
                    FWP_CONDITION_VALUE0_0 { byteBlob: app_id },
                );
                self.add(FWPM_LAYER_ALE_AUTH_CONNECT_V4, sublayer, 15, FWP_ACTION_PERMIT, &mut [remote, port, app])
            }
            IpAddr::V6(ip) => {
                let mut range = FWP_V6_ADDR_AND_MASK { addr: ip.octets(), prefixLength: bits };
                let mut remote = condition(
                    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, FWP_V6_ADDR_MASK,
                    FWP_CONDITION_VALUE0_0 { v6AddrMask: &mut range },
                );
                let mut app = condition(
                    FWPM_CONDITION_ALE_APP_ID, FWP_MATCH_EQUAL, FWP_BYTE_BLOB_TYPE,
                    FWP_CONDITION_VALUE0_0 { byteBlob: app_id },
                );
                self.add(FWPM_LAYER_ALE_AUTH_CONNECT_V6, sublayer, 15, FWP_ACTION_PERMIT, &mut [remote, port, app])
            }
        }
    }

    fn add(
        &self,
        layer: GUID,
        sublayer: GUID,
        weight: u8,
        action: FWP_ACTION_TYPE,
        conditions: &mut [FWPM_FILTER_CONDITION0],
    ) -> Result<(), String> {
        let provider = provider_key();
        let mut name: Vec<u16> = "Foxray VPN Kill Switch"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let mut filter = FWPM_FILTER0 {
            layerKey: layer,
            subLayerKey: sublayer,
            providerKey: if self.block_all { &provider as *const _ as *mut _ } else { ptr::null_mut() },
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: weight },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: if conditions.is_empty() {
                ptr::null_mut()
            } else {
                conditions.as_mut_ptr()
            },
            action: FWPM_ACTION0 {
                r#type: action,
                ..Default::default()
            },
            ..Default::default()
        };
        filter.displayData.name = name.as_mut_ptr();
        check(
            unsafe { FwpmFilterAdd0(self.engine, &filter, ptr::null_mut(), ptr::null_mut()) },
            "Installing a Kill Switch rule",
        )
    }
}
impl Drop for KillSwitch {
    fn drop(&mut self) {
        if self.block_all && self.active && !self.engine.is_null() {
            let _ = cleanup_static_policy_with_engine(self.engine);
        }
        unsafe {
            if !self.engine.is_null() {
                FwpmEngineClose0(self.engine);
                self.engine = ptr::null_mut();
            }
        }
    }
}

impl KillSwitch {
    pub fn disable(mut self) -> Result<(), String> {
        let result = if self.block_all && self.active {
            cleanup_static_policy_with_engine(self.engine)
        } else {
            Ok(())
        };
        self.active = false;
        unsafe {
            FwpmEngineClose0(self.engine);
            self.engine = ptr::null_mut();
        }
        result
    }

    pub fn leave_policy_installed(mut self) {
        // A static Kill Switch must keep protecting traffic if routes could not be restored.
        // Startup cleanup will remove this provider-owned policy after route recovery.
        self.active = false;
        unsafe {
            if !self.engine.is_null() {
                FwpmEngineClose0(self.engine);
                self.engine = ptr::null_mut();
            }
        }
    }
}

fn provider_key() -> GUID {
    GUID::from_u128(0x70e2d685_7bd8_4bc1_9751_54a4f271f4ad)
}

fn sublayer_key() -> GUID {
    GUID::from_u128(0xf0263a22_5f68_4e53_9bef_9ce66894c93b)
}

fn same_guid(left: &GUID, right: &GUID) -> bool {
    left.data1 == right.data1
        && left.data2 == right.data2
        && left.data3 == right.data3
        && left.data4 == right.data4
}

pub fn cleanup_stale() -> Result<(), String> {
    let session = FWPM_SESSION0::default();
    let mut engine = ptr::null_mut();
    check(unsafe { FwpmEngineOpen0(ptr::null(), RPC_C_AUTHN_WINNT, ptr::null(), &session, &mut engine) },
        "Opening Windows firewall for stale Kill Switch cleanup")?;
    let result = cleanup_static_policy_with_engine(engine);
    unsafe { FwpmEngineClose0(engine) };
    result
}

fn cleanup_static_policy_with_engine(engine: HANDLE) -> Result<(), String> {
    check(unsafe { FwpmTransactionBegin0(engine, 0) }, "Starting Kill Switch cleanup")?;
    if let Err(error) = cleanup_static_policy_objects(engine) {
        unsafe { FwpmTransactionAbort0(engine) };
        return Err(error);
    }
    check(unsafe { FwpmTransactionCommit0(engine) }, "Committing Kill Switch cleanup")
}

fn cleanup_static_policy_objects(engine: HANDLE) -> Result<(), String> {
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmFilterCreateEnumHandle0, FwpmFilterDeleteByKey0, FwpmFilterDestroyEnumHandle0,
        FwpmFilterEnum0, FwpmProviderDeleteByKey0, FwpmSubLayerDeleteByKey0,
    };
    let provider = provider_key();
    let mut enumerator = ptr::null_mut();
    check(unsafe { FwpmFilterCreateEnumHandle0(engine, ptr::null(), &mut enumerator) }, "Enumerating firewall rules")?;
    loop {
        let mut filters = ptr::null_mut();
        let mut count = 0u32;
        let status = unsafe { FwpmFilterEnum0(engine, enumerator, 64, &mut filters, &mut count) };
        if status != 0 {
            unsafe { FwpmFilterDestroyEnumHandle0(engine, enumerator) };
            return Err(format!("Enumerating firewall rules: {}", std::io::Error::from_raw_os_error(status as i32)));
        }
        let entries = if count == 0 { &[][..] } else { unsafe { std::slice::from_raw_parts(filters, count as usize) } };
        let mut failure = None;
        for entry in entries {
            let filter = unsafe { &**entry };
            if filter.providerKey.is_null() || !same_guid(unsafe { &*filter.providerKey }, &provider) {
                continue;
            }
            let status = unsafe { FwpmFilterDeleteByKey0(engine, &filter.filterKey) };
            if status != 0 && status != 0x8032_0003 {
                failure = Some(format!("Removing Foxray firewall rule: {}", std::io::Error::from_raw_os_error(status as i32)));
                break;
            }
        }
        if !filters.is_null() {
            unsafe { FwpmFreeMemory0((&mut filters as *mut *mut *mut FWPM_FILTER0).cast()) };
        }
        if let Some(error) = failure {
            unsafe { FwpmFilterDestroyEnumHandle0(engine, enumerator) };
            return Err(error);
        }
        if count == 0 { break; }
    }
    unsafe { FwpmFilterDestroyEnumHandle0(engine, enumerator) };
    let sublayer = sublayer_key();
    let status = unsafe { FwpmSubLayerDeleteByKey0(engine, &sublayer) };
    if status != 0 && status != 0x8032_0007 {
        return Err(format!("Removing Foxray firewall sublayer: {}", std::io::Error::from_raw_os_error(status as i32)));
    }
    let status = unsafe { FwpmProviderDeleteByKey0(engine, &provider) };
    if status != 0 && status != 0x8032_0005 {
        return Err(format!("Removing Foxray firewall provider: {}", std::io::Error::from_raw_os_error(status as i32)));
    }
    Ok(())
}
fn condition(
    field: GUID,
    operation: FWP_MATCH_TYPE,
    kind: FWP_DATA_TYPE,
    value: FWP_CONDITION_VALUE0_0,
) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: operation,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: kind,
            Anonymous: value,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader, Write},
        net::{Ipv4Addr, ToSocketAddrs},
        process::{Child, Command, Stdio},
        time::Duration,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfTable2, IF_TYPE_SOFTWARE_LOOPBACK, MIB_IF_TABLE2,
    };

    fn loopback_name() -> String {
        let mut table: *mut MIB_IF_TABLE2 = ptr::null_mut();
        assert_eq!(unsafe { GetIfTable2(&mut table) }, 0);
        assert!(!table.is_null());
        let entries = unsafe {
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
        };
        let result = entries
            .iter()
            .find(|row| row.Type == IF_TYPE_SOFTWARE_LOOPBACK)
            .map(|row| {
                let end = row
                    .Alias
                    .iter()
                    .position(|ch| *ch == 0)
                    .unwrap_or(row.Alias.len());
                String::from_utf16_lossy(&row.Alias[..end])
            });
        unsafe {
            FreeMibTable(table.cast());
        }
        result.expect("No loopback adapter")
    }

    fn child_can_connect(ip: Ipv4Addr) -> bool {
        let script = format!(
            "$c = [System.Net.Sockets.TcpClient]::new(); try {{ $t = $c.ConnectAsync('{ip}', 443); if ($t.Wait(4000) -and $c.Connected) {{ exit 0 }} }} catch {{ }} finally {{ $c.Dispose() }}; exit 1"
        );
        Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("Could not run connectivity probe")
            .success()
    }

    fn child_dns_responds(server: Ipv4Addr) -> bool {
        // A successful UDP send does not prove that a firewall passed the packet.
        // Send a DNS query and wait for an actual reply with the same transaction ID.
        let script = format!("$c = [System.Net.Sockets.UdpClient]::new(); try {{ $c.Client.ReceiveTimeout = 3000; $c.Connect('{server}',53); $q = [byte[]](18,52,1,0,0,1,0,0,0,0,0,0,7,101,120,97,109,112,108,101,3,99,111,109,0,0,1,0,1); [void]$c.Send($q,$q.Length); $peer = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Any,0); $r = $c.Receive([ref]$peer); if ($r.Length -ge 12 -and $r[0] -eq 18 -and $r[1] -eq 52) {{ exit 0 }}; exit 1 }} catch {{ exit 1 }} finally {{ $c.Dispose() }}");
        Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("Could not run DNS connectivity probe")
            .success()
    }

    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    #[ignore = "changes the Windows firewall and requires an administrator"]
    fn firewall_holder_child() {
        let _guard =
            KillSwitch::install(&loopback_name(), &[], &[]).expect("Could not install firewall");
        println!("FOXRAY_FIREWALL_READY");
        std::io::stdout().flush().unwrap();
        std::thread::sleep(Duration::from_secs(60));
    }

    #[test]
    #[ignore = "started by the Kill Switch endpoint allow-list test"]
    fn firewall_endpoint_probe_child() {
        let ip = std::env::var("FOXRAY_TEST_FIREWALL_IP").unwrap().parse::<Ipv4Addr>().unwrap();
        let result = std::net::TcpStream::connect_timeout(
            &std::net::SocketAddr::from((ip, 443)), Duration::from_secs(3));
        std::process::exit(i32::from(result.is_err()));
    }

    #[test]
    #[ignore = "changes the Windows firewall and requires an administrator"]
    fn firewall_blocks_and_cleans_up() {
        let ip = ("github.com", 443)
            .to_socket_addrs()
            .unwrap()
            .find_map(|address| match address.ip() {
                IpAddr::V4(ip) => Some(ip),
                _ => None,
            })
            .expect("No IPv4 address for github.com");
        assert!(
            child_can_connect(ip),
            "The test runner has no baseline IPv4 connectivity"
        );
        let loopback = loopback_name();
        let output = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", "Get-DnsClientServerAddress -AddressFamily IPv4 | ForEach-Object { $_.ServerAddresses }"])
            .output().expect("Could not find DNS servers");
        let dns_servers = String::from_utf8_lossy(&output.stdout);
        let dns = dns_servers.lines().filter_map(|line| line.trim().parse::<Ipv4Addr>().ok())
            .chain([Ipv4Addr::new(1, 1, 1, 1)])
            .find(|server| !server.is_loopback() && child_dns_responds(*server))
            .expect("No DNS server replied before installing protection");
        {
            let _guard = KillSwitch::install_dns_protection(&loopback)
                .expect("Could not install DNS protection");
            assert!(!child_dns_responds(dns), "DNS escaped the VPN interface");
            assert!(child_can_connect(ip), "DNS protection blocked unrelated traffic");
        }
        assert!(child_dns_responds(dns), "DNS protection was not removed");
        {
            let _guard = KillSwitch::install(&loopback, &[], &[]).expect("Could not install firewall");
            assert!(
                !child_can_connect(ip),
                "The firewall allowed non-Foxray traffic"
            );
        }
        assert!(
            child_can_connect(ip),
            "Network did not return after firewall cleanup"
        );
        {
            let bypass = [IpCidr::new_host(ip.into())];
            let _guard = KillSwitch::install(&loopback, &bypass, &[])
                .expect("Could not install firewall with bypass");
            assert!(child_can_connect(ip), "The explicit bypass was not honored");
        }
        {
            let endpoint = [std::net::SocketAddr::from((ip, 443))];
            let _guard = KillSwitch::install(&loopback, &[], &endpoint)
                .expect("Could not install firewall with a Foxray endpoint allow-list");
            assert!(!child_can_connect(ip), "A non-Foxray process reached the VPN endpoint");
            let status = Command::new(std::env::current_exe().unwrap())
                .args(["--ignored", "--exact", "firewall::tests::firewall_endpoint_probe_child", "--nocapture"])
                .env("FOXRAY_TEST_FIREWALL_IP", ip.to_string())
                .status().expect("Could not run Foxray endpoint probe");
            assert!(status.success(), "Foxray could not reach its VPN endpoint");
        }
        let mut child = ChildGuard(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    "firewall::tests::firewall_holder_child",
                    "--nocapture",
                ])
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap(),
        );
        let stdout = child.0.stdout.take().unwrap();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let ready = BufReader::new(stdout)
                .lines()
                .any(|line| line.is_ok_and(|line| line.contains("FOXRAY_FIREWALL_READY")));
            let _ = tx.send(ready);
        });
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(30)),
            Ok(true),
            "Firewall holder did not start"
        );
        assert!(
            !child_can_connect(ip),
            "The helper firewall did not block traffic"
        );
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        std::thread::sleep(Duration::from_secs(2));
        assert!(
            !child_can_connect(ip),
            "Kill Switch stopped blocking after forced helper termination"
        );
        cleanup_stale().expect("Could not clean stale Kill Switch policy");
        let mut restored = false;
        for _ in 0..5 {
            if child_can_connect(ip) {
                restored = true;
                break;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        assert!(
            restored,
            "Network did not return after forced helper termination"
        );
        KillSwitch::install(&loopback, &[], &[])
            .expect("Could not reinstall the firewall")
            .leave_policy_installed();
        assert!(
            !child_can_connect(ip),
            "The Kill Switch policy did not remain after its engine handle was closed"
        );
        cleanup_stale().expect("Could not remove the preserved Kill Switch policy");
        assert!(
            child_can_connect(ip),
            "Network did not return after the preserved policy was cleaned up"
        );
    }
}
