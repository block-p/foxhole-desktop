#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

#[cfg(target_os = "macos")]
gpui::actions!(foxhole, [QuitFoxhole, ShowFoxhole]);

mod account;
#[cfg(target_os = "linux")]
mod app_vpn;
mod auth;
#[cfg(any(target_os = "windows", test))]
mod diagnostics;
#[cfg(target_os = "linux")]
mod firewall;
#[cfg(target_os = "windows")]
#[path = "firewall_windows.rs"]
mod firewall;
mod flags;
mod guardian;
mod http;
mod icons;
mod logfile;
mod network;
mod proxy;
mod routing;
mod serverlist;
#[cfg(target_os = "linux")]
mod tray;
#[cfg(target_os = "linux")]
mod tunnel;
#[cfg(target_os = "windows")]
#[path = "tunnel_windows.rs"]
mod tunnel;
#[cfg(target_os = "macos")]
#[path = "tunnel_macos.rs"]
mod tunnel;
#[cfg(target_os = "windows")]
mod system_proxy_windows;
#[cfg(target_os = "macos")]
mod system_proxy_macos;
#[cfg(target_os = "windows")]
use system_proxy_windows::SystemProxy;
#[cfg(target_os = "macos")]
use system_proxy_macos::SystemProxy;
#[cfg(target_os = "windows")]
mod windows_routes;
mod udp;
mod updates;

use account::{AccountState, FirefoxAccount};
use gpui::{
    App, Bounds, Context, FocusHandle, InteractiveElement, Render, SharedString, Window,
    WindowBounds, WindowOptions, div, prelude::*, px, rgb, size,
};
use gpui_platform::application;
use serverlist::Country;
use std::{
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

struct Connection {
    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    tunnel: Option<tunnel::Tunnel>,
    proxy: proxy::Proxy,
    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    system_proxy: Option<SystemProxy>,
    country: String,
    country_code: String,
    kill_switch: bool,
    failed: bool,
    recovering: bool,
    login_prompted: bool,
    next_login_check: Instant,
    #[cfg(target_os = "linux")]
    apps: Vec<app_vpn::AppSession>,
}

#[cfg(target_os = "linux")]
struct SystemProxy {
    values: Vec<(&'static str, &'static str, String)>,
}

#[cfg(target_os = "linux")]
impl SystemProxy {
    fn enable(address: std::net::SocketAddr) -> Result<Self, String> {
        let keys = [
            ("org.gnome.system.proxy", "mode"),
            ("org.gnome.system.proxy.http", "enabled"),
            ("org.gnome.system.proxy.http", "host"),
            ("org.gnome.system.proxy.http", "port"),
            ("org.gnome.system.proxy.https", "host"),
            ("org.gnome.system.proxy.https", "port"),
            ("org.gnome.system.proxy.socks", "host"),
            ("org.gnome.system.proxy.socks", "port"),
        ];
        let mut values = Vec::new();
        for (schema, key) in keys {
            let output = std::process::Command::new("gsettings")
                .args(["get", schema, key])
                .output()
                .map_err(|e| e.to_string())?;
            if !output.status.success() {
                return Err("Could not read system proxy settings".into());
            }
            values.push((
                schema,
                key,
                String::from_utf8_lossy(&output.stdout).trim().to_owned(),
            ));
        }
        let guard = Self { values };
        let host = address.ip().to_string();
        let port = address.port().to_string();
        for (schema, key, value) in [
            ("org.gnome.system.proxy.http", "host", host.as_str()),
            ("org.gnome.system.proxy.http", "port", port.as_str()),
            ("org.gnome.system.proxy.http", "enabled", "true"),
            ("org.gnome.system.proxy.https", "host", host.as_str()),
            ("org.gnome.system.proxy.https", "port", port.as_str()),
            ("org.gnome.system.proxy.socks", "host", host.as_str()),
            ("org.gnome.system.proxy.socks", "port", port.as_str()),
            ("org.gnome.system.proxy", "mode", "manual"),
        ] {
            let status = std::process::Command::new("gsettings")
                .args(["set", schema, key, value])
                .status()
                .map_err(|e| e.to_string())?;
            if !status.success() {
                return Err("Could not set system proxy".into());
            }
        }
        Ok(guard)
    }
}

#[cfg(target_os = "linux")]
impl Drop for SystemProxy {
    fn drop(&mut self) {
        for (schema, key, value) in self.values.iter().rev() {
            let _ = std::process::Command::new("gsettings")
                .args(["set", schema, key, value])
                .status();
        }
    }
}

const BACKGROUND: u32 = 0x101311;
const PANEL: u32 = 0x191d1a;
const PANEL_HIGHLIGHT: u32 = 0x202722;
const TEXT: u32 = 0xf0f3ef;
const MUTED: u32 = 0x929b94;
const GREEN: u32 = 0xa8ed68;
const BORDER: u32 = 0x2a332d;

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Overview,
    Account,
    Routing,
}

const ROUTING_ACTIONS: [(&str, &str, &str); 6] = [
    ("route-vpn", "VPN", "proxy vpn"),
    ("route-direct", "Direct", "proxy direct"),
    ("route-block", "Block", "proxy block"),
    ("route-bypass", "Bypass IP", "tun direct"),
    ("route-shield-allow", "Shield allow", "shield allow"),
    ("route-shield-block", "Shield block", "shield block"),
];

#[derive(Clone, Copy)]
enum ProxyField {
    Ip,
    Port,
}

#[derive(Clone)]
struct Candidate {
    server: serverlist::Server,
    country: String,
    code: String,
}

struct FoxholeApp {
    page: Page,
    locations: Vec<Country>,
    locations_busy: bool,
    locations_error: Option<SharedString>,
    account: Option<FirefoxAccount>,
    account_status: SharedString,
    account_busy: bool,
    account_request: u64,
    connection: Option<Connection>,
    connecting: bool,
    cancel_connect: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    disconnecting: bool,
    installing: bool,
    helper_installed: bool,
    connection_error: Option<SharedString>,
    use_system_proxy: bool,
    proxy_ip: String,
    proxy_port: String,
    proxy_config_error: Option<SharedString>,
    proxy_ip_focus: FocusHandle,
    proxy_port_focus: FocusHandle,
    selected: Option<String>,
    routing_rules: routing::Rules,
    routing_draft: Option<String>,
    routing_target: String,
    routing_target_focus: FocusHandle,
    routing_target_selected: bool,
    routing_action: usize,
    #[cfg(target_os = "linux")]
    app_launch_busy: bool,
    routing_status: Option<SharedString>,
    ping_busy: bool,
    ping_result: Option<SharedString>,
    ping_generation: u64,
    latencies: std::collections::HashMap<String, Option<Duration>>,
    whole_system: bool,
    public_ip: Option<network::PublicIp>,
    ip_revealed: bool,
    available_update: Option<(String, String)>,
    ip_request: u64,
    ip_busy: bool,
    ip_error: Option<SharedString>,
    traffic: Option<(Instant, u64, u64)>,
    speeds: (u64, u64),
    #[cfg(target_os = "linux")]
    direct_traffic: Option<(String, Instant, u64, u64)>,
    #[cfg(target_os = "linux")]
    tray: Option<ksni::blocking::Handle<tray::Tray>>,
}

impl FoxholeApp {
    fn refresh_regions(&mut self, cx: &mut Context<Self>) {
        if self.locations_busy {
            return;
        }
        self.locations_busy = true;
        self.locations_error = None;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { serverlist::fetch_countries() })
                .await;
            this.update(cx, |this, cx| {
                this.locations_busy = false;
                match result {
                    Ok(countries) => {
                        if this.selected.as_ref().is_some_and(|code| {
                            !countries.iter().any(|country| {
                                &country.code == code
                                    && country.servers.iter().any(|server| !server.quarantined)
                            })
                        }) {
                            this.selected = None;
                        }
                        this.reset_ping();
                        #[cfg(target_os = "linux")]
                        if let Some(tray) = &this.tray {
                            let regions = countries
                                .iter()
                                .filter(|country| {
                                    country.servers.iter().any(|server| !server.quarantined)
                                })
                                .map(|country| (country.code.clone(), country.name.clone()))
                                .collect();
                            tray.update(|tray| tray.regions = regions);
                        }
                        this.locations = countries;
                    }
                    Err(error) => this.locations_error = Some(error.into()),
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn open_firefox(&mut self, cx: &mut Context<Self>) {
        self.account_status = match account::open_firefox_sign_in() {
            Ok(()) => {
                "Firefox opened. Sign in there, then return to Foxray and press Connect.".into()
            }
            Err(error) => error.into(),
        };
        cx.notify();
    }

    fn check_account(&mut self, cx: &mut Context<Self>) {
        let needs_login = self.connection.as_ref().is_some_and(|connection| connection.proxy.login_required());
        if (self.connection.is_some() && !needs_login) || self.connecting || self.account_busy {
            return;
        }
        let state = account::check_firefox_account();
        self.finish_account_check(state, cx);
    }

    fn finish_account_check(&mut self, state: AccountState, cx: &mut Context<Self>) {
        let needs_login = self.connection.as_ref().is_some_and(|connection| connection.proxy.login_required());
        if needs_login {
            if let AccountState::SignedIn(account) = &state {
                if self.connection.as_ref().is_some_and(|connection| connection.proxy.resume_with_account(account.clone())) {
                    self.apply_firefox_account(state);
                    self.account_status = "New Firefox session found. Reconnecting to the same region…".into();
                } else {
                    self.account_status = "Sign in again in Firefox, then check the account.".into();
                }
            } else {
                self.apply_firefox_account(state);
            }
        } else {
            self.apply_firefox_account(state);
        }
        cx.notify();
    }

    fn apply_firefox_account(&mut self, state: AccountState) {
        match state {
            AccountState::SignedIn(account) => {
                let verified = if account.verified {
                    "verified"
                } else {
                    "not verified yet"
                };
                self.account_status =
                    format!("Firefox account found: {} · {}", account.email, verified).into();
                self.account = Some(account);
            }
            AccountState::NoProfile => {
                self.account_status = "No Firefox profile found for this user.".into();
                self.account = None;
            }
            AccountState::SignedOut => {
                self.account_status =
                    "Firefox is not signed in. Open Firefox and sign in first.".into();
                self.account = None;
            }
            AccountState::Error(error) => {
                self.account_status = error.into();
                self.account = None;
            }
        }
    }

    fn authorize_mozilla(&mut self, cx: &mut Context<Self>) {
        if self.account_busy {
            return;
        }
        let Some(account) = self.account.clone() else {
            self.account_status = "Check or sign in to your Firefox account first.".into();
            cx.notify();
            return;
        };
        self.account_busy = true;
        let request = self.account_request;
        self.account_status = "Asking Mozilla for the Firefox VPN permission…".into();
        cx.notify();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { auth::request_vpn_token(&account) })
                .await;
            this.update(cx, |this, cx| {
                if this.account_request != request {
                    return;
                }
                this.account_busy = false;
                this.account_status = match result {
                    Ok(_) => {
                        "Mozilla issued a VPN pass. Choose a region on Overview to connect.".into()
                    }
                    Err(error) => error.into(),
                };
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn sign_out(&mut self, cx: &mut Context<Self>) {
        if self.connecting {
            return;
        }
        if self.connection.is_some() {
            self.disconnect(cx);
        }
        self.account_request += 1;
        self.account = None;
        self.account_busy = false;
        self.account_status = "Signed out of Foxray. Your Firefox sign-in stays unchanged.".into();
        cx.notify();
    }
    fn candidates(&self) -> Vec<Candidate> {
        let mut seen = std::collections::HashSet::new();
        self.locations
            .iter()
            .filter(|country| {
                self.selected
                    .as_ref()
                    .map_or(!country.locked, |code| *code == country.code)
            })
            .flat_map(|country| {
                country
                    .servers
                    .iter()
                    .filter(|server| !server.quarantined)
                    .map(move |server| (country, server))
            })
            .filter(|(_, server)| seen.insert((server.hostname.as_str(), server.port)))
            .take(32)
            .map(|(country, server)| Candidate {
                server: server.clone(),
                country: country.name.clone(),
                code: country.code.clone(),
            })
            .collect()
    }

    fn reset_ping(&mut self) {
        self.ping_generation += 1;
        self.ping_busy = false;
        self.ping_result = None;
    }

    fn edit_proxy_field(
        &mut self,
        field: ProxyField,
        event: &gpui::KeyDownEvent,
        cx: &mut Context<Self>,
    ) {
        if self.whole_system || self.connection.is_some() || self.connecting || self.disconnecting {
            return;
        }
        let value = match field {
            ProxyField::Ip => &mut self.proxy_ip,
            ProxyField::Port => &mut self.proxy_port,
        };
        let key = event.keystroke.key.as_str();
        let select_all = (event.keystroke.modifiers.control || event.keystroke.modifiers.platform)
            && key.eq_ignore_ascii_case("a");
        let changed = if select_all || key == "delete" {
            if value.is_empty() {
                false
            } else {
                value.clear();
                true
            }
        } else if key == "backspace" {
            value.pop().is_some()
        } else if let Some(text) = event.keystroke.key_char.as_deref() {
            let valid_chars = match field {
                ProxyField::Ip => text
                    .chars()
                    .all(|ch| ch.is_ascii_digit() || matches!(ch, '.' | ':')),
                ProxyField::Port => text.chars().all(|ch| ch.is_ascii_digit()),
            };
            if valid_chars && value.len() + text.len() <= 45 {
                value.push_str(text);
                true
            } else {
                false
            }
        } else {
            false
        };
        if !changed {
            return;
        }

        self.proxy_config_error = match proxy::local_bind(&self.proxy_ip, &self.proxy_port) {
            Ok(_) => match proxy::save_local_settings(&self.proxy_ip, &self.proxy_port) {
                Ok(()) => None,
                Err(error) => Some(error.into()),
            },
            Err(error) => Some(error.into()),
        };
        cx.notify();
    }

    fn ping_region(&mut self, cx: &mut Context<Self>) {
        if self.ping_busy || self.connecting || self.disconnecting {
            return;
        }
        let probes: Vec<_> = self
            .locations
            .iter()
            .flat_map(|country| {
                country
                    .servers
                    .iter()
                    .filter(|server| !server.quarantined)
                    .map(move |server| (country.code.clone(), server.hostname.clone(), server.port))
            })
            .collect();
        if probes.is_empty() {
            self.ping_result = Some("No VPN servers are available.".into());
            cx.notify();
            return;
        }
        self.ping_generation += 1;
        self.ping_busy = true;
        self.ping_result = None;
        self.latencies.clear();
        let generation = self.ping_generation;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let results = cx
                .background_spawn(async move {
                    let ranked = network::rank_endpoints(
                        probes
                            .iter()
                            .map(|(_, host, port)| (host.clone(), *port, None))
                            .collect(),
                    );
                    let mut results: std::collections::HashMap<String, Option<Duration>> = probes
                        .iter()
                        .map(|(code, _, _)| (code.clone(), None))
                        .collect();
                    for (index, latency) in ranked {
                        let entry = results.get_mut(&probes[index].0).unwrap();
                        if entry.is_none_or(|current| latency < current) {
                            *entry = Some(latency);
                        }
                    }
                    results
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                if generation == this.ping_generation {
                    this.ping_busy = false;
                    this.latencies = results;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn refresh_ip(&mut self, cx: &mut Context<Self>) {
        if self.ip_busy
            || self.connecting
            || self.disconnecting
            || self
                .connection
                .as_ref()
                .is_some_and(|connection| connection.failed)
        {
            return;
        }
        self.ip_request += 1;
        let request = self.ip_request;
        let endpoint = self
            .connection
            .as_ref()
            .map(|connection| connection.proxy.ip_lookup());
        #[cfg(target_os = "linux")]
        let tunnel_interface = self
            .connection
            .as_ref()
            .and_then(|connection| connection.tunnel.as_ref())
            .map(|tunnel| tunnel.interface_name());
        #[cfg(target_os = "windows")]
        let tunnel_interface = self
            .connection
            .as_ref()
            .and_then(|connection| connection.tunnel.as_ref())
            .map(|tunnel| tunnel.interface_name());
        #[cfg(target_os = "macos")]
        let tunnel_interface = self
            .connection
            .as_ref()
            .and_then(|connection| connection.tunnel.as_ref())
            .map(|tunnel| tunnel.interface_name());
        self.ip_busy = true;
        self.ip_error = None;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    #[cfg(target_os = "linux")]
                    if let Some(interface) = tunnel_interface {
                        return tunnel::verify_public_ip(&interface);
                    }
                    #[cfg(target_os = "windows")]
                    if let Some(interface) = tunnel_interface {
                        return tunnel::verify_public_ip(&interface);
                    }
                    #[cfg(target_os = "macos")]
                    if tunnel_interface.is_some() {
                        return network::public_ip(None);
                    }
                    match endpoint {
                        Some((addr, routes)) => network::proxy_public_ip(addr, routes),
                        None => network::public_ip(None),
                    }
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                if this.ip_request != request {
                    return;
                }
                this.ip_busy = false;
                match result {
                    Ok(ip) => this.public_ip = Some(ip),
                    Err(error) => {
                        this.public_ip = None;
                        this.ip_error = Some(error.into());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn connect(&mut self, cx: &mut Context<Self>) {
        let bind = if self.whole_system {
            None
        } else {
            match proxy::local_bind(&self.proxy_ip, &self.proxy_port) {
                Ok(address) => Some(address),
                Err(error) => {
                    self.connection_error = Some(error.into());
                    cx.notify();
                    return;
                }
            }
        };
        self.connect_on(bind, cx);
    }

    fn toggle_system_proxy(&mut self, cx: &mut Context<Self>) {
        if self.connecting || self.disconnecting || self.installing {
            return;
        }

        let enabled = !self.use_system_proxy;
        self.connection_error = None;
        if let Some(connection) = self.connection.as_mut() {
            // System proxy only applies to Proxy mode. A tunnel already routes
            // system traffic directly through its virtual interface.
            if self.whole_system {
                return;
            }

            #[cfg(target_os = "linux")]
            let result = if enabled {
                SystemProxy::enable(connection.proxy.local).map(|proxy| {
                    connection.system_proxy = Some(proxy);
                })
            } else {
                drop(connection.system_proxy.take());
                Ok(())
            };

            #[cfg(target_os = "windows")]
            let result = if enabled {
                system_proxy_windows::SystemProxy::enable(connection.proxy.local).map(|proxy| {
                    connection.system_proxy = Some(proxy);
                })
            } else {
                match connection.system_proxy.take() {
                    Some(proxy) => proxy.disable(),
                    None => Ok(()),
                }
            };

            #[cfg(target_os = "macos")]
            let result = if enabled {
                system_proxy_macos::SystemProxy::enable(connection.proxy.local).map(|proxy| {
                    connection.system_proxy = Some(proxy);
                })
            } else {
                match connection.system_proxy.take() {
                    Some(proxy) => proxy.disable(),
                    None => Ok(()),
                }
            };

            if let Err(error) = result {
                self.connection_error = Some(error.into());
                cx.notify();
                return;
            }
        }

        self.use_system_proxy = enabled;
        #[cfg(target_os = "windows")]
        if let Err(error) = system_proxy_windows::save_preference(enabled) {
            self.connection_error = Some(error.into());
        }
        #[cfg(target_os = "macos")]
        if let Err(error) = system_proxy_macos::save_preference(enabled) {
            self.connection_error = Some(error.into());
        }
        cx.notify();
    }

    fn connect_on(&mut self, bind: Option<std::net::SocketAddr>, cx: &mut Context<Self>) {
        if self.connecting || self.disconnecting || self.installing || self.connection.is_some() {
            return;
        }
        if self.whole_system && !self.helper_installed {
            self.connection_error = Some(
                "Install the system tunnel helper to use Tunnel mode, or select Proxy mode.".into(),
            );
            cx.notify();
            return;
        }
        let candidates = self.candidates();
        let all_locations = self.locations.clone();
        if candidates.is_empty() {
            self.connection_error =
                Some("No usable VPN locations are loaded. Refresh regions and try again.".into());
            cx.notify();
            return;
        }
        let Some(account) = self.account.clone() else {
            self.connecting = true;
            let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            self.cancel_connect = Some(cancel.clone());
            self.connection_error = None;
            cx.notify();
            cx.spawn(async move |this, cx| {
                let state = cx
                    .background_spawn(async { account::check_firefox_account() })
                    .await;
                let _ = this.update(cx, |this, cx| {
                    if cancel.load(Ordering::Relaxed) {
                        this.disconnecting = false;
                        cx.notify();
                        return;
                    }
                    this.connecting = false;
                    this.cancel_connect = None;
                    this.apply_firefox_account(state);
                    if this.account.is_some() {
                        this.connect_on(bind, cx);
                    } else {
                        this.page = Page::Account;
                        cx.notify();
                    }
                });
            })
            .detach();
            return;
        };
        let automatic = self.selected.is_none();
        let whole_system = self.whole_system;
        #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
        let use_system_proxy = self.use_system_proxy;
        self.connecting = true;
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        self.cancel_connect = Some(cancel.clone());
        let worker_cancel = cancel.clone();
        self.public_ip = None;
        self.ip_revealed = false;
        self.connection_error = None;
        self.reset_ping();
        self.ip_request += 1;
        self.ip_busy = false;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let result: Result<_, String> = cx
                .background_spawn(async move {
                    let rules = routing::Rules::load()?;
                    let proxy_rules = if whole_system {
                        rules.for_tunnel()
                    } else {
                        rules.clone()
                    };
                    let order = if automatic {
                        let endpoints = candidates
                            .iter()
                            .map(|entry| (entry.server.hostname.clone(), entry.server.port, None))
                            .collect();
                        let ranked = network::rank_endpoints(endpoints)
                            .into_iter()
                            .map(|(index, _)| index)
                            .collect::<Vec<_>>();
                        if ranked.is_empty() {
                            (0..candidates.len()).collect()
                        } else {
                            ranked
                        }
                    } else {
                        (0..candidates.len()).collect()
                    };
                    let mut last_error =
                        "No VPN server responded. Try Ping or pick a region.".to_owned();
                    let mut active = None;
                    for index in order.into_iter().take(4) {
                        if worker_cancel.load(Ordering::Relaxed) {
                            return Err("Connection cancelled.".into());
                        }
                        let entry = &candidates[index];
                        match proxy::Proxy::start(
                            account.clone(),
                            entry.server.clone(),
                            bind,
                            proxy_rules.clone(),
                            whole_system,
                        ) {
                            Ok(proxy) => {
                                active = Some((proxy, entry.country.clone(), entry.code.clone()));
                                break;
                            }
                            Err(error) => {
                                let auth_error = ["HTTP 401", "HTTP 403", "HTTP 429", "HTTP 451"]
                                    .iter()
                                    .any(|status| error.contains(status));
                                last_error = error;
                                if auth_error {
                                    break;
                                }
                            }
                        }
                    }
                    let (mut proxy, country, country_code) = active.ok_or(last_error)?;
                    if !whole_system {
                        proxy.set_alternatives(all_locations.iter()
                            .filter(|candidate| candidate.code == country_code)
                            .flat_map(|candidate| candidate.servers.iter())
                            .filter(|server| !server.quarantined)
                            .cloned()
                            .collect());
                    }
                    if worker_cancel.load(Ordering::Relaxed) {
                        proxy.stop_and_wait();
                        return Err("Connection cancelled.".into());
                    }
                    let mut ip = proxy.initial_ip.take();
                    #[cfg(target_os = "linux")]
                    let tunnel = if whole_system {
                        let (tunnel, system_ip) = tunnel::Tunnel::start(
                            proxy.local,
                            proxy.upstream,
                            rules.kill_switch,
                            &rules.bypass,
                        )?;
                        ip = system_ip;
                        Some(tunnel)
                    } else {
                        None
                    };
                    #[cfg(target_os = "windows")]
                    let tunnel = if whole_system {
                        let alternatives = proxy::Proxy::prepare_tunnel_alternatives(
                            all_locations.iter()
                                .filter(|candidate| candidate.code == country_code)
                                .flat_map(|candidate| candidate.servers.iter())
                                .filter(|server| !server.quarantined)
                                .cloned()
                                .collect(),
                            &worker_cancel,
                        );
                        let renewal_addresses = proxy::Proxy::prepare_renewal_addresses(&worker_cancel);
                        let mut bypass = rules.bypass.clone();
                        let mut vpn_endpoints: Vec<std::net::SocketAddr> = Vec::new();
                        for endpoint in std::iter::once(proxy.upstream)
                            .chain(alternatives.iter().flat_map(|item| item.addresses.iter().copied()))
                            .chain(renewal_addresses.iter().flat_map(|(_, addresses)| addresses.iter().copied()))
                        {
                            if !vpn_endpoints.contains(&endpoint) {
                                vpn_endpoints.push(endpoint);
                            }
                            if !bypass.iter().any(|network| network.contains(&endpoint.ip())) {
                                bypass.push(cidr::IpCidr::new_host(endpoint.ip()));
                            }
                        }
                        if worker_cancel.load(Ordering::Relaxed) {
                            proxy.stop_and_wait();
                            return Err("Connection cancelled.".into());
                        }
                        let (tunnel, system_ip) = tunnel::Tunnel::start(
                            proxy.local,
                            proxy.upstream,
                            rules.kill_switch,
                            &bypass,
                            &rules.bypass,
                            &vpn_endpoints,
                            &worker_cancel,
                        )?;
                        proxy.set_tunnel_alternatives(alternatives);
                        proxy.set_renewal_addresses(renewal_addresses);
                        ip = Some(system_ip);
                        Some(tunnel)
                    } else {
                        None
                    };
                    #[cfg(target_os = "macos")]
                    let tunnel = if whole_system {
                        if rules.kill_switch {
                            return Err("Kill Switch is not available on macOS yet; turn it off in Routing rules to use Tunnel mode.".into());
                        }
                        let alternatives = proxy::Proxy::prepare_tunnel_alternatives(
                            all_locations.iter()
                                .filter(|candidate| candidate.code == country_code)
                                .flat_map(|candidate| candidate.servers.iter())
                                .filter(|server| !server.quarantined)
                                .cloned()
                                .collect(),
                            &worker_cancel,
                        );
                        let renewal_addresses = proxy::Proxy::prepare_renewal_addresses(&worker_cancel);
                        let mut bypass = rules.bypass.clone();
                        for endpoint in std::iter::once(proxy.upstream)
                            .chain(alternatives.iter().flat_map(|item| item.addresses.iter().copied()))
                            .chain(renewal_addresses.iter().flat_map(|(_, addresses)| addresses.iter().copied()))
                        {
                            if !bypass.iter().any(|network| network.contains(&endpoint.ip())) {
                                bypass.push(cidr::IpCidr::new_host(endpoint.ip()));
                            }
                        }
                        if worker_cancel.load(Ordering::Relaxed) {
                            proxy.stop_and_wait();
                            return Err("Connection cancelled.".into());
                        }
                        let (tunnel, system_ip) = tunnel::Tunnel::start(
                            proxy.local,
                            proxy.upstream,
                            rules.kill_switch,
                            &bypass,
                            &worker_cancel,
                        )?;
                        proxy.set_tunnel_alternatives(alternatives);
                        proxy.set_renewal_addresses(renewal_addresses);
                        ip = system_ip;
                        Some(tunnel)
                    } else {
                        None
                    };
                    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
                    let system_proxy = if use_system_proxy && !whole_system {
                        Some(SystemProxy::enable(proxy.local)?)
                    } else {
                        None
                    };
                    if worker_cancel.load(Ordering::Relaxed) {
                        #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
                        if let Some(tunnel) = tunnel {
                            let _ = tunnel.wait_for_cleanup();
                        }
                        #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
                        drop(system_proxy);
                        proxy.stop_and_wait();
                        return Err("Connection cancelled.".into());
                    }
                    Ok((
                        Connection {
                            #[cfg(target_os = "linux")]
                            tunnel,
                            #[cfg(target_os = "windows")]
                            tunnel,
                            #[cfg(target_os = "macos")]
                            tunnel,
                            proxy,
                            #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
                            system_proxy,
                            country,
                            country_code,
                            kill_switch: whole_system && rules.kill_switch,
                            failed: false,
                            recovering: false,
                            login_prompted: false,
                            next_login_check: Instant::now(),
                            #[cfg(target_os = "linux")]
                            apps: Vec::new(),
                        },
                        ip,
                    ))
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                if cancel.load(Ordering::Relaxed) {
                    if let Ok((connection, _)) = result {
                        cx.spawn(async move |this, cx| {
                            cx.background_spawn(async move {
                                #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
                                if let Some(tunnel) = connection.tunnel {
                                    let _ = tunnel.wait_for_cleanup();
                                }
                                connection.proxy.stop_and_wait();
                            })
                            .await;
                            let _ = this.update(cx, |this, cx| {
                                this.disconnecting = false;
                                this.cancel_connect = None;
                                cx.notify();
                            });
                        })
                        .detach();
                    } else {
                        this.disconnecting = false;
                        this.cancel_connect = None;
                    }
                    cx.notify();
                    return;
                }
                this.connecting = false;
                this.cancel_connect = None;
                match result {
                    Ok((connection, ip)) => {
                        this.speeds = (0, 0);
                        this.connection = Some(connection);
                        this.public_ip = ip;
                        this.ip_error = None;
                        this.update_tray_connection();
                    }
                    Err(error) => {
                        #[cfg(target_os = "windows")]
                        diagnostics::record(&error);
                        logfile::note_error("connection failed", &error);
                        this.connection_error = Some(error.into());
                        this.refresh_ip(cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn select_region(&mut self, code: String, cx: &mut Context<Self>) {
        if self.connecting
            || self.disconnecting
            || self.installing
            || !self.locations.iter().any(|country| {
                country.code == code && country.servers.iter().any(|server| !server.quarantined)
            })
        {
            return;
        }
        self.page = Page::Overview;
        self.connection_error = None;
        if self
            .connection
            .as_ref()
            .is_some_and(|active| active.country_code == code)
        {
            cx.notify();
            return;
        }
        if self
            .connection
            .as_ref()
            .is_some_and(|active| active.kill_switch)
        {
            self.connection_error =
                Some("Disconnect before changing region while Kill Switch is active.".into());
            cx.notify();
            return;
        }
        self.selected = Some(code);
        self.reset_ping();
        if self.connection.is_some() {
            self.stop_connection(true, cx);
        }
        cx.notify();
    }

    fn disconnect(&mut self, cx: &mut Context<Self>) {
        if let Some(cancel) = &self.cancel_connect {
            cancel.store(true, Ordering::Relaxed);
            self.connecting = false;
            self.disconnecting = true;
            self.connection_error = None;
            cx.notify();
            return;
        }
        self.stop_connection(false, cx);
    }

    fn stop_connection(&mut self, reconnect: bool, cx: &mut Context<Self>) {
        let Some(mut connection) = self.connection.take() else {
            return;
        };
        self.traffic = None;
        self.reset_ping();
        #[cfg(target_os = "linux")]
        {
            self.direct_traffic = None;
        }
        self.speeds = (0, 0);
        self.public_ip = None;
        self.ip_request += 1;
        self.ip_busy = false;
        self.disconnecting = true;
        self.update_tray_connection();
        let previous_address = connection.proxy.local;
        cx.spawn(async move |this, cx| {
            let result: Result<(), String> = cx
                .background_spawn(async move {
                    #[cfg(target_os = "linux")]
                    let result = connection
                        .tunnel
                        .take()
                        .map(tunnel::Tunnel::wait_for_cleanup)
                        .transpose()
                        .map(|_| ());
                    #[cfg(target_os = "windows")]
                    let result = connection
                        .tunnel
                        .take()
                        .map(tunnel::Tunnel::wait_for_cleanup)
                        .transpose()
                        .map(|_| ());
                    #[cfg(target_os = "macos")]
                    let result = connection
                        .tunnel
                        .take()
                        .map(tunnel::Tunnel::wait_for_cleanup)
                        .transpose()
                        .map(|_| ());
                    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
                    let result = Ok(());
                    #[cfg(target_os = "linux")]
                    drop(connection.system_proxy.take());
                    #[cfg(target_os = "windows")]
                    let result = match connection.system_proxy.take() {
                        Some(system_proxy) => result.and(system_proxy.disable()),
                        None => result,
                    };
                    #[cfg(target_os = "macos")]
                    let result = match connection.system_proxy.take() {
                        Some(system_proxy) => result.and(system_proxy.disable()),
                        None => result,
                    };
                    connection.proxy.stop_and_wait();
                    result
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.disconnecting = false;
                match result {
                    Ok(()) if reconnect => this.connect_on(Some(previous_address), cx),
                    result => {
                        if let Err(error) = result
                            && this.connection_error.is_none()
                        {
                            this.connection_error = Some(error.into());
                        }
                        this.refresh_ip(cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn install_helper(&mut self, cx: &mut Context<Self>) {
        self.installing = true;
        self.connection_error = None;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let result = cx.background_spawn(async { tunnel::install() }).await;
            let _ = this.update(cx, |this, cx| {
                this.installing = false;
                match result {
                    Ok(()) => this.helper_installed = true,
                    Err(error) => this.connection_error = Some(error.into()),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn has_tray(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            return self.tray.as_ref().is_some_and(|handle| !handle.is_closed());
        }
        #[cfg(not(target_os = "linux"))]
        cfg!(target_os = "macos")
    }

    fn update_tray_connection(&self) {
        #[cfg(target_os = "linux")]
        if let Some(tray) = &self.tray {
            let active = self
                .connection
                .as_ref()
                .map(|connection| (connection.country_code.clone(), connection.country.clone()));
            tray.update(|tray| tray.active = active);
        }
    }

    fn close_window(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.has_tray() {
            window.remove_window();
        } else {
            cx.quit();
        }
    }

    fn sample(&mut self, cx: &mut Context<Self>) {
        let Some(connection) = self.connection.as_mut() else {
            #[cfg(target_os = "linux")]
            if !self.connecting && !self.disconnecting {
                let sample = network::interface_traffic()
                    .map(|(interface, down, up)| (interface, Instant::now(), down, up));
                let previous = std::mem::replace(&mut self.direct_traffic, sample);
                let old_speeds = self.speeds;
                self.speeds = match (&self.direct_traffic, previous) {
                    (Some((interface, now, down, up)), Some((old, before, old_down, old_up)))
                        if *interface == old =>
                    {
                        let seconds = now.duration_since(before).as_secs_f64();
                        (
                            (down.saturating_sub(old_down) as f64 / seconds) as u64,
                            (up.saturating_sub(old_up) as f64 / seconds) as u64,
                        )
                    }
                    _ => (0, 0),
                };
                if self.page == Page::Overview && old_speeds != self.speeds {
                    cx.notify();
                }
            }
            return;
        };
        #[cfg(target_os = "linux")]
        connection.apps.retain(app_vpn::AppSession::is_alive);
        let error = connection.proxy.failure();
        #[cfg(target_os = "linux")]
        let error = error.or_else(|| {
            connection
                .tunnel
                .as_mut()
                .is_some_and(tunnel::Tunnel::exited)
                .then(|| "System tunnel stopped.".into())
        });
        #[cfg(target_os = "windows")]
        let error = error.or_else(|| {
            connection
                .tunnel
                .as_mut()
                .is_some_and(tunnel::Tunnel::exited)
                .then(|| "System tunnel stopped.".into())
        });
        #[cfg(target_os = "macos")]
        let error = error.or_else(|| {
            connection
                .tunnel
                .as_mut()
                .is_some_and(tunnel::Tunnel::exited)
                .then(|| "System tunnel stopped.".into())
        });
        if let Some(error) = error {
            #[cfg(target_os = "windows")]
            if !connection.failed { diagnostics::record(&error); }
            if connection.kill_switch {
                if error == "Connection lost after repeated reconnect attempts." {
                    self.connection_error = Some(
                        "Disconnected after repeated VPN recovery attempts. Check your connection and reconnect.".into(),
                    );
                    self.disconnect(cx);
                    return;
                }
                if !connection.failed {
                    self.ip_request += 1;
                    self.ip_busy = false;
                }
                connection.failed = true;
                #[cfg(target_os = "windows")]
                let message = format!("Connection failed. Kill Switch blocks traffic while the tunnel helper is stopped. Disconnect to clear the session. {error}");
                #[cfg(not(target_os = "windows"))]
                let message = format!("Connection failed. Kill Switch keeps traffic blocked until you disconnect. {error}");
                self.connection_error = Some(message.into());
                self.public_ip = None;
                self.speeds = (0, 0);
                cx.notify();
                return;
            }
            self.disconnect(cx);
            self.connection_error = Some(error.into());
            return;
        }
        let recovering = connection.proxy.recovering();
        let login_required = connection.proxy.login_required();
        if login_required && !connection.login_prompted {
            connection.login_prompted = true;
            self.page = Page::Account;
            self.account_status = auth::SESSION_INVALID.into();
            cx.notify();
        } else if !login_required {
            connection.login_prompted = false;
        }
        if login_required && Instant::now() >= connection.next_login_check && !self.account_busy {
            connection.next_login_check = Instant::now() + Duration::from_secs(5);
            self.account_busy = true;
            let request = self.account_request;
            cx.spawn(async move |this, cx| {
                let state = cx.background_spawn(async { account::check_firefox_account() }).await;
                let _ = this.update(cx, |this, cx| {
                    if this.account_request != request { return; }
                    this.account_busy = false;
                    if this.connection.as_ref().is_some_and(|connection| connection.proxy.login_required()) {
                        this.finish_account_check(state, cx);
                    }
                });
            }).detach();
        }
        if connection.recovering != recovering {
            connection.recovering = recovering;
            cx.notify();
            if recovering {
                self.ip_request += 1;
                self.ip_busy = false;
                self.public_ip = None;
            } else {
                self.refresh_ip(cx);
                return;
            }
        }
        let old = (self.speeds, self.traffic.map(|(_, down, up)| (down, up)));
        let now = Instant::now();
        let down = connection.proxy.traffic.received.load(Ordering::Relaxed);
        let up = connection.proxy.traffic.sent.load(Ordering::Relaxed);
        if let Some((previous, old_down, old_up)) = self.traffic.replace((now, down, up)) {
            let seconds = now.duration_since(previous).as_secs_f64();
            self.speeds = (
                ((down - old_down) as f64 / seconds) as u64,
                ((up - old_up) as f64 / seconds) as u64,
            );
        }
        if self.page == Page::Overview && old != (self.speeds, Some((down, up))) {
            cx.notify();
        }
    }
}

impl Render for FoxholeApp {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let active_page = self.page;
        let page = match active_page {
            Page::Overview => self
                .overview_page(_window.viewport_size().width >= px(940.), cx)
                .into_any_element(),
            Page::Account => self.account_page(cx).into_any_element(),
            Page::Routing => self.routing_page(cx).into_any_element(),
        };

        div()
            .flex()
            .size_full()
            .bg(rgb(BACKGROUND))
            .text_color(rgb(TEXT))
            .font_family("Inter")
            .child(
                div()
                    .w(px(228.))
                    .flex_shrink_0()
                    .h_full()
                    .flex()
                    .flex_col()
                    .border_r_1()
                    .border_color(rgb(BORDER))
                    .px(px(18.))
                    .py(px(24.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .mb(px(38.))
                            .child(
                                div()
                                    .size(px(36.))
                                    .rounded(px(12.))
                                    .bg(rgb(GREEN))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .text_color(rgb(BACKGROUND))
                                    .font_weight(gpui::FontWeight::BOLD)
                                    .child("f"),
                            )
                            .child(
                                div()
                                    .text_size(px(18.))
                                    .font_weight(gpui::FontWeight::BOLD)
                                    .child("foxray"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(rgb(MUTED))
                                    .child(concat!("v", env!("CARGO_PKG_VERSION"))),
                            ),
                    )
                    .child(
                        div()
                            .id("nav-overview")
                            .child(nav_item("Overview", active_page == Page::Overview))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.page = Page::Overview;
                                cx.notify();
                            })),
                    )
                    .child(
                        div()
                            .id("nav-account")
                            .child(nav_item("Mozilla account", active_page == Page::Account))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.page = Page::Account;
                                cx.notify();
                            })),
                    )
                    .child(
                        div()
                            .id("nav-routing")
                            .role(gpui::Role::Button)
                            .aria_label("Routing")
                            .child(nav_item("Routing", active_page == Page::Routing))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.page = Page::Routing;
                                cx.notify();
                            })),
                    )
                    .child(div().flex_1())
                    .child(
                        div()
                            .rounded(px(12.))
                            .border_1()
                            .border_color(rgb(BORDER))
                            .p(px(12.))
                            .text_size(px(12.))
                            .text_color(rgb(MUTED))
                            .child(if self.connection.is_some() {
                                "Foxray · Connected"
                            } else {
                                "Foxray · Offline"
                            }),
                    )
                    .when(self.account.is_some() && !self.connecting, |el| {
                        el.child(
                            button("sign-out-sidebar", "Sign out of Foxray", false)
                                .w_full()
                                .mt(px(12.))
                                .on_click(cx.listener(|this, _, _, cx| this.sign_out(cx))),
                        )
                    }),
            )
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .h_full()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .flex()
                            .justify_end()
                            .items_center()
                            .child(
                                div()
                                    .flex_1()
                                    .h(px(38.))
                                    .on_mouse_down(gpui::MouseButton::Left, |_, window, _| {
                                        window.start_window_move()
                                    }),
                            )
                            .gap_1()
                            .px(px(12.))
                            .py(px(5.))
                            .bg(rgb(PANEL))
                            .border_b_1()
                            .border_color(rgb(BORDER))
                            .children(_window.window_controls().minimize.then(|| {
                                window_button(WindowIcon::Minimize)
                                    .on_click(|_, window, _| window.minimize_window())
                            }))
                            .children(_window.window_controls().maximize.then(|| {
                                window_button(if _window.is_maximized() {
                                    WindowIcon::Restore
                                } else {
                                    WindowIcon::Maximize
                                })
                                .on_click(|_, window, _| window.zoom_window())
                            }))
                            .child(window_button(WindowIcon::Close).on_click(
                                cx.listener(|this, _, window, cx| this.close_window(window, cx)),
                            )),
                    )
                    .child(div().flex_1().min_h(px(0.)).overflow_hidden().child(page)),
            )
    }
}

impl FoxholeApp {
    fn routing_page(&self, cx: &Context<Self>) -> impl IntoElement {
        scroll_y("routing-scroll").w_full().min_w(px(0.)).overflow_x_hidden().flex().flex_1().h_full().flex_col().gap_4().px(px(32.)).py(px(24.))
            .child(div().w_full().min_w(px(0.)).whitespace_normal().text_size(px(24.)).child("Routing rules"))
            .child(div().text_size(px(13.)).text_color(rgb(MUTED))
                .child("Choose what to do with a domain or IP range. Reconnect to apply saved rules."))
            .child(div().flex().flex_col().gap_2().p(px(12.)).rounded(px(12.)).bg(rgb(PANEL))
                .child(div().text_size(px(13.)).child("Add a routing rule"))
                .child(div().flex().flex_wrap().gap_2().children(
                    ROUTING_ACTIONS.into_iter().enumerate()
                        .filter(|(index, _)| *index != 3 || cfg!(any(target_os = "linux", target_os = "windows", target_os = "macos")))
                        .map(|(index, (id, label, _))| {
                            button(id, label, index == self.routing_action).h(px(32.)).py(px(0.))
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.routing_action = index;
                                    this.routing_target_focus.focus(window, cx);
                                    cx.notify();
                                }))
                        })))
                .child(div().flex().items_center().gap_2()
                    .child(proxy_text_field(
                        "routing-target",
                        "Domain or IP range",
                        if self.routing_target.is_empty() {
                            if self.routing_action == 3 { "192.0.2.0/24" } else { "example.org" }
                        } else {
                            self.routing_target.as_str()
                        },
                        &self.routing_target_focus,
                        220.,
                    ).flex_1().min_w(px(0.))
                        .when(self.routing_target.is_empty(), |el| el.text_color(rgb(MUTED)))
                        .when(self.routing_target_selected, |el| el.bg(rgb(0x375740)))
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.routing_target_selected = false;
                            this.routing_target_focus.focus(window, cx);
                            cx.notify();
                        }))
                        .on_key_down(cx.listener(|this, event, _, cx| this.edit_routing_target(event, cx))))
                    .child(button("add-routing-rule", "Add rule", true).h(px(36.)).py(px(0.))
                        .on_click(cx.listener(|this, _, _, cx| this.add_routing_target(cx))))))
            .child(div().text_size(px(12.)).text_color(rgb(MUTED)).whitespace_normal()
                .child(if cfg!(target_os = "linux") {
                    "Kill Switch works in Tunnel mode on Linux. Explicit bypass rules still apply."
                } else if cfg!(target_os = "windows") {
                    "Kill Switch keeps traffic blocked if the tunnel helper stops. Disconnect to clear stale protection; explicit bypass rules still apply."
                } else {
                    "A system Kill Switch is unavailable in this desktop build."
                }))
            .when(self.routing_draft.is_none(), |el| {
                el.child(div().flex().flex_wrap().gap_2().children([
                    (routing::Feature::Ads, "shield-ads", "Ads blocking: on", "Ads blocking: off"),
                    (routing::Feature::Malware, "shield-malware", "Malware blocking: on", "Malware blocking: off"),
                    (routing::Feature::KillSwitch, "kill-switch", "Kill Switch: on", "Kill Switch: off"),
                ].into_iter()
                .filter(|(feature, ..)| cfg!(target_os = "linux") || !matches!(feature, routing::Feature::KillSwitch))
                .map(|(feature, id, on, off)| {
                    let enabled = self.routing_rules.enabled(feature);
                    button(id, if enabled { on } else { off }, enabled)
                        .on_click(cx.listener(move |this, _, _, cx| this.toggle_routing(feature, cx)))
                })))
            })
            .child(format!("{} saved rules", self.routing_rules.len()))
            .when_some(self.routing_status.clone(), |el, message| el.child(div().whitespace_normal().child(message)))
            .when(self.routing_draft.is_none(), |el| el.child(
                button("edit-routing", "Manage rules", true)
                    .on_click(cx.listener(|this, _, _, cx| {
                        match routing::read() {
                            Ok(text) => {
                                this.routing_draft = Some(text);
                                this.routing_status = None;
                            }
                            Err(error) => this.routing_status = Some(error.into()),
                        }
                        cx.notify();
                    }))))
            .when_some(self.routing_draft.clone(), |el, draft| {
                el.child(div().flex().flex_wrap().gap_2()
                    .child(button("copy-routing", "Copy rules", false)
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(draft) = &this.routing_draft {
                                cx.write_to_clipboard(gpui::ClipboardItem::new_string(draft.clone()));
                            }
                        })))
                    .child(button("paste-routing", "Paste rules", false)
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
                                match routing::Rules::parse(&text) {
                                    Ok(_) if text.len() <= 65_536 => {
                                        this.routing_draft = Some(text);
                                        this.routing_status = None;
                                    }
                                    Ok(_) => this.routing_status = Some("Routing rules exceed 64 KiB.".into()),
                                    Err(error) => this.routing_status = Some(error.into()),
                                }
                            } else {
                                this.routing_status = Some("Clipboard has no text.".into());
                            }
                            cx.notify();
                        })))
                    .child(button("save-routing", "Save", true)
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(draft) = &this.routing_draft {
                                match routing::save(draft) {
                                    Ok(rules) => {
                                        this.routing_rules = rules;
                                        this.routing_draft = None;
                                        this.routing_status = Some("Rules saved. Reconnect to apply them.".into());
                                    }
                                    Err(error) => this.routing_status = Some(error.into()),
                                }
                                cx.notify();
                            }
                        })))
                    .child(button("cancel-routing", "Cancel", false)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.routing_draft = None;
                            this.routing_status = None;
                            cx.notify();
                        }))))
                    .child(div().flex().flex_col().gap_2().children(
                        draft.lines().enumerate().filter(|(_, line)| !line.trim().is_empty())
                            .map(|(index, line)| div().flex().items_center().gap_2()
                                .child(div().flex_1().min_w(px(0.)).whitespace_normal().child(line.to_owned()))
                                .child(div().id(("remove-rule", index)).role(gpui::Role::Button)
                                    .aria_label(format!("Remove rule {}", index + 1))
                                    .cursor_pointer().px(px(8.)).child("×")
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if let Some(draft) = &mut this.routing_draft {
                                            *draft = draft.lines().enumerate()
                                                .filter(|(line, _)| *line != index)
                                                .map(|(_, line)| line).collect::<Vec<_>>().join("\n");
                                            cx.notify();
                                        }
                                    }))))))
            })
    }

    fn edit_routing_target(&mut self, event: &gpui::KeyDownEvent, cx: &mut Context<Self>) {
        let key = event.keystroke.key.as_str();
        let shortcut = event.keystroke.modifiers.control || event.keystroke.modifiers.platform;
        if key == "enter" {
            self.add_routing_target(cx);
            return;
        }
        if shortcut && key.eq_ignore_ascii_case("a") {
            self.routing_target_selected = true;
        } else if matches!(key, "backspace" | "delete") {
            if self.routing_target_selected {
                self.routing_target.clear();
            } else {
                self.routing_target.pop();
            }
            self.routing_target_selected = false;
        } else {
            let pasted = if shortcut && key.eq_ignore_ascii_case("v") {
                cx.read_from_clipboard().and_then(|item| item.text())
            } else {
                None
            };
            let Some(text) = pasted
                .as_deref()
                .or_else(|| event.keystroke.key_char.as_deref())
            else {
                return;
            };
            let text = text.trim();
            if !text.is_empty()
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b".-:/".contains(&byte))
            {
                if self.routing_target_selected {
                    self.routing_target.clear();
                }
                self.routing_target_selected = false;
                if self.routing_target.len() + text.len() <= 254 {
                    self.routing_target.push_str(text);
                }
            }
        }
        cx.notify();
    }

    fn add_routing_target(&mut self, cx: &mut Context<Self>) {
        let target = self.routing_target.trim();
        if target.is_empty() {
            self.routing_status = Some("Enter a domain or an IP range.".into());
            cx.notify();
            return;
        }
        let result = (|| {
            let mut updated = match &self.routing_draft {
                Some(draft) => draft.clone(),
                None => routing::read()?,
            };
            if !updated.is_empty() && !updated.ends_with('\n') {
                updated.push('\n');
            }
            updated.push_str(ROUTING_ACTIONS[self.routing_action].2);
            updated.push(' ');
            updated.push_str(target);
            updated.push('\n');
            if self.routing_draft.is_some() {
                routing::Rules::parse(&updated)?;
                self.routing_draft = Some(updated);
            } else {
                self.routing_rules = routing::save(&updated)?;
            }
            Ok::<(), String>(())
        })();
        self.routing_status = Some(match result {
            Ok(()) => {
                self.routing_target.clear();
                self.routing_target_selected = false;
                if self.routing_draft.is_some() {
                    "Rule added to the draft. Choose Save to apply it.".into()
                } else {
                    "Rule saved. Reconnect to apply it.".into()
                }
            }
            Err(error) => error.into(),
        });
        cx.notify();
    }

    fn toggle_routing(&mut self, feature: routing::Feature, cx: &mut Context<Self>) {
        if self.routing_draft.is_some() {
            return;
        }
        self.routing_status = Some(match routing::toggle(feature) {
            Ok(rules) => {
                self.routing_rules = rules;
                "Settings saved. Reconnect to apply them.".into()
            }
            Err(error) => error.into(),
        });
        cx.notify();
    }

    #[cfg(target_os = "linux")]
    fn launch_app(&mut self, cx: &mut Context<Self>) {
        if self.app_launch_busy || self.whole_system {
            return;
        }
        let Some(connection) = &self.connection else {
            return;
        };
        let proxy = connection.proxy.local;
        self.app_launch_busy = true;
        self.connection_error = None;
        cx.notify();
        let selection = cx.prompt_for_paths(gpui::PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Select an executable to run in the VPN".into()),
        });
        cx.spawn(async move |this, cx| {
            let result = match selection.await {
                Ok(Ok(Some(paths))) => match paths.into_iter().next() {
                    Some(path) => {
                        cx.background_spawn(async move {
                            app_vpn::launch_selected(proxy, path).map(Some)
                        })
                        .await
                    }
                    None => Ok(None),
                },
                Ok(Ok(None)) => Ok(None),
                Ok(Err(error)) => Err(error.to_string()),
                Err(error) => Err(error.to_string()),
            };
            let _ = this.update(cx, |this, cx| {
                this.app_launch_busy = false;
                if let Some(connection) = &mut this.connection
                    && connection.proxy.local == proxy
                {
                    match result {
                        Ok(Some(app)) => connection.apps.push(app),
                        Ok(None) => {}
                        Err(error) => this.connection_error = Some(error.into()),
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    #[cfg(target_os = "linux")]
    fn app_controls(&self, cx: &Context<Self>) -> impl IntoElement {
        div()
            .h(px(36.))
            .flex_shrink_0()
            .flex()
            .items_center()
            .gap_2()
            .child(
                button("app-vpn", "Launch app through VPN", false)
                    .h(px(36.))
                    .on_click(cx.listener(|this, _, _, cx| this.launch_app(cx))),
            )
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .h(px(18.))
                    .truncate()
                    .text_size(px(12.))
                    .text_color(rgb(MUTED))
                    .child(if self.app_launch_busy {
                        "Opening isolated app…".to_owned()
                    } else {
                        self.connection
                            .as_ref()
                            .filter(|connection| !connection.apps.is_empty())
                            .map(|connection| {
                                format!(
                                    "Launched in VPN: {}",
                                    connection
                                        .apps
                                        .iter()
                                        .map(|app| app.name.as_str())
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                )
                            })
                            .unwrap_or_default()
                    }),
            )
    }

    fn overview_page(&mut self, side_by_side: bool, cx: &mut Context<Self>) -> impl IntoElement {
        let loading = self.locations_busy;
        let error = self.locations_error.clone();
        let connected = self.connection.as_ref();
        let can_select =
            connected.is_none() && !self.connecting && !self.disconnecting && !self.installing;
        let can_edit_proxy = can_select && !self.whole_system;
        let card_error = self
            .connection_error
            .clone()
            .or_else(|| self.proxy_config_error.clone())
            .or_else(|| {
                connected
                    .filter(|connection| connection.recovering)
                    .map(|_| "Reconnecting to the same country…".into())
            });
        let location = connected
            .filter(|connection| !connection.failed)
            .map(|connection| connection.country.as_str())
            .unwrap_or(if self.connecting {
                "Connecting…"
            } else {
                "Not connected"
            })
            .to_owned();
        let flag_code = connected
            .filter(|connection| !connection.failed)
            .map(|connection| connection.country_code.as_str());
        let proxy_local = connected
            .filter(|connection| !connection.failed && !self.whole_system)
            .map(|connection| connection.proxy.local);
        let server_endpoint = connected
            .filter(|connection| !connection.failed)
            .map(|connection| (connection.proxy.upstream, connection.country_code.clone()));
        let (down, up) = self.speeds;
        let total = self
            .traffic
            .map(|(_, down, up)| (down, up))
            .unwrap_or_default();

        let connection_card = div()
            .rounded(px(16.))
            .bg(rgb(PANEL))
            .border_1()
            .border_color(rgb(BORDER))
            .relative()
            .overflow_hidden()
            .min_w(px(0.))
            .p(px(10.))
            .h(px(186.))
            .flex_shrink_0()
            .flex()
            .flex_col()
            .gap_1()
            .when_some(flag_code, |el, code| {
                el.child(
                    div().absolute().inset_0().child(
                        gpui::img(format!("wideflags/{}.png", code.to_ascii_lowercase()))
                            .size_full()
                            .object_fit(gpui::ObjectFit::Cover)
                            .opacity(0.20),
                    ),
                )
            })
            .child(
                div()
                    .relative()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .relative()
                            .size(px(28.))
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .justify_center()
                            .when_some(flag_code, |el, code| el.child(flags::badge(code, 24.))),
                    )
                    .child(
                        div()
                            .relative()
                            .id("vpn-location")
                            .role(gpui::Role::Status)
                            .aria_label(format!("VPN location: {location}"))
                            .flex_1()
                            .min_w(px(0.))
                            .h(px(24.))
                            .flex()
                            .items_center()
                            .truncate()
                            .text_size(px(17.))
                            .child(location),
                    )
                    .child({
                        let disconnect = connected.is_some() || self.connecting;
                        let active = connected
                            .is_some_and(|connection| !connection.failed && !connection.recovering);
                        let pending = self.disconnecting;
                        div()
                            .relative()
                            .id("vpn-power")
                            .role(gpui::Role::Button)
                            .aria_label(if pending {
                                "VPN connection in progress"
                            } else if disconnect {
                                "Disconnect VPN"
                            } else {
                                "Connect VPN"
                            })
                            .size(px(56.))
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .justify_center()
                            .rounded(px(28.))
                            .cursor_pointer()
                            .bg(rgb(if active { GREEN } else { PANEL_HIGHLIGHT }))
                            .border_1()
                            .border_color(rgb(if active { GREEN } else { BORDER }))
                            .text_color(rgb(if active { BACKGROUND } else { TEXT }))
                            .child(icons::icon_sized(
                                if disconnect { "power-active" } else { "power" },
                                34.,
                            ))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if pending {
                                    return;
                                } else if disconnect {
                                    this.disconnect(cx);
                                } else {
                                    this.connect(cx);
                                }
                            }))
                    }),
            )
            .child(
                div()
                    .relative()
                    .h(px(36.))
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        button("proxy-mode", "Proxy mode", !self.whole_system)
                            .h(px(36.))
                            .py(px(0.))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if can_select {
                                    this.whole_system = false;
                                    cx.notify();
                                }
                            })),
                    )
                    .when(
                        cfg!(any(target_os = "linux", target_os = "windows", target_os = "macos")),
                        |el| {
                            el.child(
                                button("tun-mode", "Tunnel mode", self.whole_system)
                                    .h(px(36.))
                                    .py(px(0.))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if can_select {
                                            this.whole_system = true;
                                            cx.notify();
                                        }
                                    })),
                            )
                        },
                    ),
            )
            .child(
                div()
                    .relative()
                    .h(px(36.))
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .relative()
                            .id("connection-status")
                            .role(gpui::Role::Status)
                            .flex_1()
                            .min_w(px(0.))
                            .text_size(px(12.))
                            .text_color(rgb(if card_error.is_some() {
                                0xffb8a8
                            } else {
                                MUTED
                            }))
                            .truncate()
                            .when_some(
                                card_error.or_else(|| self.ping_result.clone()),
                                |el, status| el.aria_label(status.clone()).child(status),
                            ),
                    )
                    .when(self.installing, |el| {
                        el.child("Waiting for administrator permission…")
                    })
                    .when(
                        can_select && self.whole_system && !self.helper_installed,
                        |el| {
                            #[cfg(any(target_os = "linux", target_os = "macos"))]
                            return el.child(
                                button(
                                    "install-helper",
                                    if cfg!(target_os = "macos") { "Set up Mac tunnel" } else { "Install system tunnel helper" },
                                    true,
                                )
                                    .on_click(
                                        cx.listener(|this, _, _, cx| this.install_helper(cx)),
                                    ),
                            );
                            #[cfg(target_os = "windows")]
                            el
                        },
                    )
                    .when(connected.is_some() && !self.whole_system, |el| {
                        #[cfg(target_os = "linux")]
                        return el.child(self.app_controls(cx));
                        #[cfg(not(target_os = "linux"))]
                        el
                    }),
            )
            .child(
                div()
                    .relative()
                    .h(px(22.))
                    .flex()
                    .items_center()
                    .gap_2()
                    .when(server_endpoint.is_some(), |el| {
                        el.rounded(px(6.)).px(px(6.)).bg(gpui::rgba(0x17321fbb))
                    })
                    .text_size(px(12.))
                    .text_color(rgb(MUTED))
                    .when_some(server_endpoint.as_ref(), |el, (_, code)| {
                        el.child(flags::badge(code, 20.))
                    })
                    .child(div().flex_1().min_w(px(0.)).truncate().child(
                        match server_endpoint.as_ref() {
                            Some((addr, _)) => format!("VPN server · {addr}"),
                            None => "VPN server · —".to_owned(),
                        },
                    )),
            );
        let local_proxy = div()
            .h(px(66.))
            .flex_shrink_0()
            .flex()
            .items_center()
            .gap_3()
            .px(px(12.))
            .rounded(px(14.))
            .border_1()
            .border_color(rgb(BORDER))
            .bg(rgb(PANEL))
            .child(
                div()
                    .w(px(92.))
                    .flex()
                    .flex_col()
                    .flex_shrink_0()
                    .child(div().truncate().text_size(px(13.)).child("Local proxy"))
                    .child(
                        div()
                            .truncate()
                            .text_size(px(11.))
                            .text_color(rgb(if proxy_local.is_some() { GREEN } else { MUTED }))
                            .child(if self.whole_system {
                                "Inactive in tunnel"
                            } else if self.proxy_ip.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_unspecified()) {
                                "LAN access without authentication"
                            } else if proxy_local.is_some() {
                                "Listening"
                            } else {
                                "SOCKS5 / HTTP"
                            }),
                    ),
            )
            .child(proxy_field_group(
                "IP address",
                proxy_text_field(
                    "proxy-listen-ip",
                    "Local proxy IP address",
                    &self.proxy_ip,
                    &self.proxy_ip_focus,
                    142.,
                )
                .when(!can_edit_proxy, |el| {
                    el.bg(rgb(PANEL)).text_color(rgb(MUTED))
                })
                .on_click(cx.listener(move |this, _, window, cx| {
                    if can_edit_proxy {
                        this.proxy_ip_focus.focus(window, cx)
                    }
                }))
                .on_key_down(cx.listener(|this, event, _, cx| {
                    this.edit_proxy_field(ProxyField::Ip, event, cx)
                })),
            ))
            .child(proxy_field_group(
                "Port",
                proxy_text_field(
                    "proxy-listen-port",
                    "Local proxy port",
                    &self.proxy_port,
                    &self.proxy_port_focus,
                    72.,
                )
                .when(!can_edit_proxy, |el| {
                    el.bg(rgb(PANEL)).text_color(rgb(MUTED))
                })
                .on_click(cx.listener(move |this, _, window, cx| {
                    if can_edit_proxy {
                        this.proxy_port_focus.focus(window, cx)
                    }
                }))
                .on_key_down(cx.listener(|this, event, _, cx| {
                    this.edit_proxy_field(ProxyField::Port, event, cx)
                })),
            ))
            .when(cfg!(any(target_os = "linux", target_os = "windows", target_os = "macos")), |el| {
                el.child(
                    div()
                        .w(px(132.))
                        .flex_shrink_0()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(
                            button("system-proxy", "System proxy", self.use_system_proxy)
                                .h(px(32.))
                                .py(px(0.))
                                .px(px(8.))
                                .w_full()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.toggle_system_proxy(cx);
                                })),
                        )
                )
            });
        let metrics = div()
            .flex()
            .gap_2()
            .min_w(px(0.))
            .when(side_by_side, |el| {
                el.w(gpui::relative(0.35))
                    .h(px(262.))
                    .flex_shrink_0()
                    .flex_col()
            })
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .h(px(112.))
                    .flex_shrink_0()
                    .rounded(px(14.))
                    .bg(rgb(PANEL))
                    .border_1()
                    .border_color(rgb(BORDER))
                    .p(px(10.))
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(div().text_size(px(12.)).text_color(rgb(MUTED)).child(
                                if connected.is_some() && !self.whole_system {
                                    "Proxy IP"
                                } else {
                                    "IP"
                                },
                            ))
                            .child(
                                icon_button(
                                    "refresh-ip",
                                    if self.ip_busy {
                                        "Refreshing IP"
                                    } else {
                                        "Refresh IP"
                                    },
                                    false,
                                )
                                .size(px(32.))
                                .on_click(cx.listener(|this, _, _, cx| this.refresh_ip(cx))),
                            ),
                    )
                    .child(
                        div()
                            .id("reveal-ip")
                            .role(gpui::Role::Button)
                            .aria_label(if self.ip_revealed {
                                "Hide IP address"
                            } else {
                                "Reveal IP address"
                            })
                            .h(px(30.))
                            .flex_shrink_0()
                            .min_w(px(0.))
                            .cursor_pointer()
                            .text_size(px(16.))
                            .whitespace_normal()
                            .on_click(cx.listener(|this, _, _, cx| {
                                if this.public_ip.is_some() {
                                    this.ip_revealed = !this.ip_revealed;
                                    cx.notify();
                                }
                            }))
                            .child(
                                self.public_ip
                                    .as_ref()
                                    .map(|ip| {
                                        if self.ip_revealed {
                                            ip.address.to_string()
                                        } else {
                                            match ip.address {
                                                std::net::IpAddr::V4(addr) => {
                                                    let [a, b, ..] = addr.octets();
                                                    format!("{a}.{b}.**.**")
                                                }
                                                std::net::IpAddr::V6(addr) => {
                                                    let [a, b, ..] = addr.segments();
                                                    format!("{a:x}:{b:x}:••••")
                                                }
                                            }
                                        }
                                    })
                                    .unwrap_or_else(|| {
                                        if self.ip_busy {
                                            "Checking IP…".into()
                                        } else {
                                            "IP unavailable".into()
                                        }
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(12.))
                            .text_color(rgb(MUTED))
                            .h(px(18.))
                            .min_w(px(0.))
                            .truncate()
                            .child(
                                self.ip_error
                                    .as_ref()
                                    .map(|error| error.to_string())
                                    .unwrap_or_else(|| {
                                        self.public_ip
                                            .as_ref()
                                            .map(|ip| {
                                                [&ip.place, &ip.network]
                                                    .into_iter()
                                                    .filter(|text| !text.is_empty())
                                                    .map(String::as_str)
                                                    .collect::<Vec<_>>()
                                                    .join(" · ")
                                            })
                                            .filter(|details| !details.is_empty())
                                            .unwrap_or_else(|| {
                                                if self.ip_busy {
                                                    "Checking network…".to_owned()
                                                } else {
                                                    "Network details unavailable".to_owned()
                                                }
                                            })
                                    }),
                            ),
                    ),
            )
            .child(metric(
                if connected.is_some() {
                    "VPN"
                } else {
                    "Network"
                },
                format!("↓ {} /s    ↑ {} /s", bytes(down), bytes(up)),
                if connected.is_some() {
                    format!("Session · ↓ {}   ↑ {}", bytes(total.0), bytes(total.1))
                } else {
                    "—".to_owned()
                },
            ));

        div()
            .flex()
            .flex_1()
            .min_w(px(0.))
            .min_h(px(0.))
            .h_full()
            .overflow_hidden()
            .flex_col()
            .px(px(24.))
            .py(px(12.))
            .gap_3()
            .when_some(self.available_update.clone(), |el, (version, url)| {
                el.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_3()
                        .child(format!("Foxray {version} is available"))
                        .child(
                            button("download-update", "Get update", true)
                                .on_click(cx.listener(move |_, _, _, cx| cx.open_url(&url))),
                        ),
                )
            })
            .child(
                div()
                    .flex()
                    .flex_shrink_0()
                    .gap_2()
                    .when(!side_by_side, |el| el.flex_col())
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .min_w(px(0.))
                            .gap(px(10.))
                            .when(side_by_side, |el| el.flex_1())
                            .child(connection_card)
                            .child(local_proxy),
                    )
                    .child(metrics),
            )
            .child(
                div()
                    .flex()
                    .justify_between()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .text_size(px(19.))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .child("VPN regions"),
                    )
                    .child(
                        div()
                            .id("regions-error")
                            .role(gpui::Role::Status)
                            .flex_1()
                            .min_w(px(0.))
                            .truncate()
                            .text_size(px(12.))
                            .text_color(rgb(0xffb8a8))
                            .when_some(error, |el, error| {
                                el.aria_label(error.clone()).child(error)
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                icon_button(
                                    "ping-region",
                                    if self.ping_busy {
                                        "Pinging regions"
                                    } else {
                                        "Ping all regions"
                                    },
                                    true,
                                )
                                .on_click(cx.listener(|this, _, _, cx| this.ping_region(cx))),
                            )
                            .child(
                                icon_button(
                                    "reload-regions",
                                    if self.locations_busy {
                                        "Refreshing regions"
                                    } else {
                                        "Refresh regions"
                                    },
                                    false,
                                )
                                .on_click(cx.listener(|this, _, _, cx| this.refresh_regions(cx))),
                            ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    .flex_1()
                    .min_h(px(0.))
                    .overflow_x_hidden()
                    .rounded(px(12.))
                    .border_1()
                    .border_color(rgb(BORDER))
                    .bg(rgb(PANEL))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_h(px(0.))
                            .child(
                                div()
                                    .id("choose-fastest")
                                    .role(gpui::Role::Button)
                                    .aria_label("Fastest")
                                    .flex()
                                    .items_center()
                                    .gap_3()
                                    .px(px(16.))
                                    .py(px(12.))
                                    .bg(rgb(if self.selected.is_none() {
                                        PANEL_HIGHLIGHT
                                    } else {
                                        PANEL
                                    }))
                                    .when(can_select, |el| el.cursor_pointer())
                                    .child(div().text_size(px(18.)).child("◎"))
                                    .child(div().flex_1().child("Fastest"))
                                    .child(
                                        div()
                                            .w(px(36.))
                                            .text_size(px(12.))
                                            .text_color(rgb(MUTED))
                                            .when(self.ping_busy, |el| el.child("···")),
                                    )
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if can_select {
                                            this.selected = None;
                                            this.reset_ping();
                                            this.connection_error = None;
                                            cx.notify();
                                        }
                                    })),
                            )
                            .when(self.locations.is_empty(), |el| {
                                el.child(div().w_full().p(px(14.)).child(if loading {
                                    "Loading regions…"
                                } else {
                                    "No regions available."
                                }))
                            })
                            .child({
                                let mut countries: Vec<_> = self.locations.iter().collect();
                                if !self.latencies.is_empty() {
                                    countries.sort_by(|left, right| {
                                        let left_time =
                                            self.latencies.get(&left.code).copied().flatten();
                                        let right_time =
                                            self.latencies.get(&right.code).copied().flatten();
                                        match (left_time, right_time) {
                                            (Some(a), Some(b)) => {
                                                a.cmp(&b).then_with(|| left.name.cmp(&right.name))
                                            }
                                            (Some(_), None) => std::cmp::Ordering::Less,
                                            (None, Some(_)) => std::cmp::Ordering::Greater,
                                            (None, None) => left.name.cmp(&right.name),
                                        }
                                    });
                                }
                                let rows: Vec<_> = countries
                                    .into_iter()
                                    .map(|country| {
                                        (
                                            country.code.clone(),
                                            country.name.clone(),
                                            country.locked,
                                            country
                                                .servers
                                                .iter()
                                                .any(|server| !server.quarantined),
                                        )
                                    })
                                    .collect();
                                let selected_code = self.selected.clone();
                                let ping_busy = self.ping_busy;
                                let latencies = self.latencies.clone();
                                let can_change =
                                    !self.connecting && !self.disconnecting && !self.installing;
                                let app = cx.entity().downgrade();
                                gpui::uniform_list(
                                    "regions-scroll",
                                    rows.len(),
                                    move |range, _, _| {
                                        rows[range]
                                            .iter()
                                            .map(|(code, name, locked, available)| {
                                                let selected = selected_code.as_ref() == Some(code);
                                                let latency = if ping_busy && *available {
                                                    "···".to_owned()
                                                } else {
                                                    match latencies.get(code) {
                                                        Some(Some(value)) => {
                                                            format!(
                                                                "{:.0} ms",
                                                                value.as_secs_f64() * 1000.0
                                                            )
                                                        }
                                                        Some(None) => "Timeout".to_owned(),
                                                        None => "—".to_owned(),
                                                    }
                                                };
                                                div()
                                                    .id(format!("country-{code}"))
                                                    .role(gpui::Role::Button)
                                                    .aria_label(format!("{} {}", name, latency))
                                                    .w_full()
                                                    .flex()
                                                    .items_center()
                                                    .gap_3()
                                                    .px(px(16.))
                                                    .h(px(44.))
                                                    .border_t_1()
                                                    .border_color(rgb(BORDER))
                                                    .bg(rgb(if selected {
                                                        PANEL_HIGHLIGHT
                                                    } else {
                                                        PANEL
                                                    }))
                                                    .child(flags::badge(code, 24.))
                                                    .child(
                                                        div()
                                                            .flex_1()
                                                            .min_w(px(0.))
                                                            .truncate()
                                                            .child(name.clone()),
                                                    )
                                                    .child(
                                                        div()
                                                            .w(px(12.))
                                                            .text_size(px(9.))
                                                            .text_color(rgb(MUTED))
                                                            .when(*locked, |el| el.child("$")),
                                                    )
                                                    .child(
                                                        div()
                                                            .w(px(64.))
                                                            .text_size(px(12.))
                                                            .text_color(rgb(
                                                                if latency == "Timeout" {
                                                                    MUTED
                                                                } else {
                                                                    GREEN
                                                                },
                                                            ))
                                                            .child(latency),
                                                    )
                                                    .when(can_change && *available, |el| {
                                                        el.cursor_pointer()
                                                            .hover(|style| {
                                                                style.bg(rgb(PANEL_HIGHLIGHT))
                                                            })
                                                            .on_click({
                                                                let app = app.clone();
                                                                let code = code.clone();
                                                                move |_, _, cx| {
                                                                    let _ = app.update(
                                                                        cx,
                                                                        |this, cx| {
                                                                            this.select_region(
                                                                                code.clone(),
                                                                                cx,
                                                                            )
                                                                        },
                                                                    );
                                                                }
                                                            })
                                                    })
                                            })
                                            .collect::<Vec<_>>()
                                    },
                                )
                                .flex_1()
                                .min_h(px(0.))
                            }),
                    ),
            )
    }

    fn account_page(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        scroll_y("account-scroll")
            .flex()
            .flex_1()
            .min_w(px(0.))
            .h_full()
            .overflow_x_hidden()
            .flex_col()
            .px(px(42.))
            .py(px(34.))
            .gap_5()
            .child(div().text_size(px(26.)).font_weight(gpui::FontWeight::SEMIBOLD).child("Mozilla account"))
            .child(
                div()
                    .w_full()
                    .min_w(px(0.))
                    .whitespace_normal()
                    .text_size(px(14.))
                    .text_color(rgb(MUTED))
                    .child("Foxray uses the sign-in already stored by Firefox. Your password is never requested here."),
            )
            .child(
                div()
                    .w_full()
                    .min_w(px(0.))
                    .rounded(px(18.))
                    .border_1()
                    .border_color(rgb(BORDER))
                    .bg(rgb(PANEL))
                    .p(px(24.))
                    .flex()
                    .flex_col()
                    .gap_4()
                    .child(div().text_size(px(13.)).text_color(rgb(MUTED)).child("FIREFOX SIGN-IN"))
                    .child(
                        div()
                            .w_full()
                            .whitespace_normal()
                            .text_size(px(16.))
                            .font_weight(gpui::FontWeight::MEDIUM)
                            .child(self.account_status.clone()),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap_3()
                            .child(button("open-firefox", "Open Firefox sign-in", false)
                                .on_click(cx.listener(|this, _, _, cx| this.open_firefox(cx))))
                            .child(button("check-firefox", "Check Firefox sign-in", false)
                                .on_click(cx.listener(|this, _, _, cx| this.check_account(cx)))),
                    )
                    .when(self.account.is_some() && !self.account_busy && !self.connecting, |el| el.child(
                        button("verify-mozilla", "Verify Mozilla VPN access", true)
                            .w_full().on_click(cx.listener(|this, _, _, cx| this.authorize_mozilla(cx)))))
                    .when(self.account.is_some() && !self.account_busy, |el| el.child(
                        button("to-regions", "Choose a VPN region", false).w_full()
                            .on_click(cx.listener(|this, _, _, cx| { this.page = Page::Overview; cx.notify(); }))))
                    .child(
                        div()
                            .w_full()
                            .whitespace_normal()
                            .text_size(px(12.))
                            .text_color(rgb(MUTED))
                            .child("The session token stays local. The VPN permission request is signed and sent directly to Mozilla; the temporary access token is discarded after validation."),
                    ),
            )
            .child(
                div()
                .w_full()
                .whitespace_normal()
                    .rounded(px(12.))
                    .border_1()
                    .border_color(rgb(0x59452b))
                    .bg(rgb(0x211d16))
                    .p(px(16.))
                    .text_size(px(13.))
                    .text_color(rgb(0xe5c98e))
                    .child("Verify checks whether Mozilla issues a VPN pass. To start forwarding traffic, choose a region and connect from Overview."),
            )
    }
}

fn nav_item(label: &'static str, active: bool) -> impl IntoElement {
    div()
        .w_full()
        .rounded(px(10.))
        .bg(rgb(if active { PANEL_HIGHLIGHT } else { BACKGROUND }))
        .px(px(12.))
        .py(px(11.))
        .mb(px(5.))
        .text_size(px(13.))
        .text_color(rgb(if active { GREEN } else { MUTED }))
        .child(label)
}

fn button(id: &'static str, label: &'static str, primary: bool) -> gpui::Stateful<gpui::Div> {
    div()
        .id(id)
        .role(gpui::Role::Button)
        .aria_label(label)
        .rounded(px(12.))
        .bg(rgb(if primary { GREEN } else { PANEL_HIGHLIGHT }))
        .border_1()
        .border_color(rgb(if primary { GREEN } else { BORDER }))
        .px(px(17.))
        .py(px(11.))
        .text_color(rgb(if primary { BACKGROUND } else { TEXT }))
        .font_weight(gpui::FontWeight::BOLD)
        .flex()
        .items_center()
        .justify_center()
        .gap_2()
        .cursor_pointer()
        .when_some(
            match id {
                "connect" | "disconnect" => Some("power"),
                "sign-out-sidebar" => Some("logout"),
                "open-firefox" | "app-vpn" => Some("external"),
                "refresh-regions" => Some("refresh"),
                _ => None,
            },
            |el, icon| el.child(icons::icon(icon)),
        )
        .child(label)
}

fn proxy_field_group(label: &'static str, field: impl IntoElement) -> impl IntoElement {
    div()
        .flex()
        .flex_col()
        .flex_shrink_0()
        .gap(px(2.))
        .child(div().text_size(px(11.)).text_color(rgb(MUTED)).child(label))
        .child(field)
}

fn proxy_text_field(
    id: &'static str,
    label: &'static str,
    value: &str,
    focus: &FocusHandle,
    width: f32,
) -> gpui::Stateful<gpui::Div> {
    div()
        .id(id)
        .role(gpui::Role::TextInput)
        .aria_label(label)
        .key_context("TextInput")
        .track_focus(focus)
        .cursor(gpui::CursorStyle::IBeam)
        .w(px(width))
        .h(px(30.))
        .px(px(9.))
        .flex()
        .items_center()
        .rounded(px(8.))
        .bg(rgb(PANEL_HIGHLIGHT))
        .border_1()
        .border_color(rgb(BORDER))
        .text_size(px(13.))
        .text_color(rgb(TEXT))
        .child(value.to_owned())
}

fn scroll_y(id: &'static str) -> gpui::Stateful<gpui::Div> {
    div().id(id).overflow_y_scroll()
}

fn icon_button(id: &'static str, label: &'static str, ping: bool) -> gpui::Stateful<gpui::Div> {
    div()
        .id(id)
        .role(gpui::Role::Button)
        .aria_label(label)
        .size(px(40.))
        .flex()
        .items_center()
        .justify_center()
        .rounded(px(10.))
        .cursor_pointer()
        .bg(rgb(PANEL_HIGHLIGHT))
        .border_1()
        .border_color(rgb(BORDER))
        .hover(|style| style.bg(rgb(BORDER)).border_color(rgb(GREEN)))
        .text_color(rgb(GREEN))
        .child(icons::icon_sized(
            if ping { "ping" } else { "refresh" },
            22.,
        ))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WindowIcon {
    Minimize,
    Maximize,
    Restore,
    Close,
}

fn window_button(icon: WindowIcon) -> gpui::Stateful<gpui::Div> {
    let (id, label) = match icon {
        WindowIcon::Minimize => ("window-minimize", "Minimize"),
        WindowIcon::Maximize | WindowIcon::Restore => ("window-maximize", "Maximize or restore"),
        WindowIcon::Close => ("window-close", "Close window"),
    };

    div()
        .id(id)
        .role(gpui::Role::Button)
        .aria_label(label)
        .size(px(30.))
        .flex()
        .items_center()
        .justify_center()
        .rounded(px(6.))
        .cursor_pointer()
        .hover(move |style| {
            style.bg(rgb(if icon == WindowIcon::Close {
                0xc42b34
            } else {
                PANEL_HIGHLIGHT
            }))
        })
        .child(
            gpui::canvas(
                |_, _, _| (),
                move |bounds, _, window, _| {
                    let position = |x, y| bounds.origin + gpui::point(px(x), px(y));
                    let mut path = gpui::PathBuilder::stroke(px(1.4));
                    match icon {
                        WindowIcon::Minimize => {
                            path.move_to(position(2.5, 7.));
                            path.line_to(position(11.5, 7.));
                        }
                        WindowIcon::Maximize => {
                            path.move_to(position(2.5, 2.5));
                            path.line_to(position(11.5, 2.5));
                            path.line_to(position(11.5, 11.5));
                            path.line_to(position(2.5, 11.5));
                            path.close();
                        }
                        WindowIcon::Restore => {
                            path.move_to(position(2., 4.5));
                            path.line_to(position(9.5, 4.5));
                            path.line_to(position(9.5, 12.));
                            path.line_to(position(2., 12.));
                            path.close();
                            path.move_to(position(4.5, 4.5));
                            path.line_to(position(4.5, 2.));
                            path.line_to(position(12., 2.));
                            path.line_to(position(12., 9.5));
                            path.line_to(position(9.5, 9.5));
                        }
                        WindowIcon::Close => {
                            path.move_to(position(2.5, 2.5));
                            path.line_to(position(11.5, 11.5));
                            path.move_to(position(11.5, 2.5));
                            path.line_to(position(2.5, 11.5));
                        }
                    }
                    if let Ok(path) = path.build() {
                        window.paint_path(path, rgb(TEXT));
                    }
                },
            )
            .size(px(14.)),
        )
}

fn metric(label: &'static str, value: String, details: String) -> impl IntoElement {
    div()
        .flex_1()
        .min_w(px(0.))
        .h(px(112.))
        .flex_shrink_0()
        .rounded(px(14.))
        .bg(rgb(PANEL))
        .border_1()
        .border_color(rgb(BORDER))
        .p(px(14.))
        .flex()
        .flex_col()
        .gap_2()
        .child(
            div()
                .h(px(18.))
                .truncate()
                .text_size(px(12.))
                .text_color(rgb(MUTED))
                .child(label),
        )
        .child(div().h(px(24.)).truncate().text_size(px(16.)).child(value))
        .child(
            div()
                .h(px(18.))
                .truncate()
                .text_size(px(12.))
                .text_color(rgb(MUTED))
                .child(details),
        )
}

fn bytes(n: u64) -> String {
    if n < 1024 {
        format!("{n} B")
    } else if n < 1024 * 1024 {
        format!("{:.1} KiB", n as f64 / 1024.)
    } else if n < 1024 * 1024 * 1024 {
        format!("{:.1} MiB", n as f64 / 1048576.)
    } else {
        format!("{:.2} GiB", n as f64 / 1073741824.)
    }
}

fn show_window(app: gpui::Entity<FoxholeApp>, cx: &mut App) {
    if let Some(window) = cx.windows().first().copied() {
        let _ = window.update(cx, |_, window, _| window.activate_window());
        return;
    }
    let bounds = Bounds::centered(None, size(px(1080.), px(760.)), cx);
    let result = cx.open_window(
        WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: None,
            app_id: Some("foxray".into()),
            window_min_size: Some(size(px(700.), px(640.))),
            ..Default::default()
        },
        move |window, cx| {
            window.set_window_title("Foxray");
            let root = app.downgrade();
            window.on_window_should_close(cx, move |window, cx| {
                let _ = root.update(cx, |app, cx| app.close_window(window, cx));
                false
            });
            app
        },
    );
    if let Err(error) = result {
        eprintln!("Could not open Foxray: {error}");
        cx.quit();
    }
    cx.activate(true);
}

fn main() {
    #[cfg(target_os = "linux")]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--app-vpn-run")) {
        let run = || -> Result<(), String> {
            let mut args = std::env::args_os().skip(2);
            let proxy = args
                .next()
                .and_then(|value| value.to_str()?.parse().ok())
                .ok_or("Invalid proxy address")?;
            let app = args.next().ok_or("Missing application path")?;
            let session = app_vpn::launch(proxy, app.into())?;
            loop {
                if let Some(result) = session.result() {
                    return result;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        };
        if let Err(error) = run() {
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--app-vpn-child")) {
        let run = || -> Result<(), Box<dyn std::error::Error>> {
            let mut args = std::env::args_os().skip(2);
            let fd = args
                .next()
                .and_then(|value| value.to_str()?.parse().ok())
                .ok_or("Invalid socket")?;
            let proxy = args
                .next()
                .and_then(|value| value.to_str()?.parse().ok())
                .ok_or("Invalid proxy")?;
            let app = args.next().ok_or("Missing application")?;
            app_vpn::child(fd, proxy, app.into())
        };
        if let Err(error) = run() {
            use std::io::Write;
            let _ = writeln!(std::io::stdout(), "ERROR {error}");
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if std::env::args().nth(1).as_deref() == Some("--tun-helper-version") {
        println!("3");
        return;
    }
    #[cfg(target_os = "linux")]
    if std::env::args().nth(1).as_deref() == Some("--tun-helper") {
        if let Err(error) = tunnel::helper(std::env::args().skip(2).collect()) {
            println!("ERROR {error}");
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(target_os = "windows")]
    if std::env::args().nth(1).as_deref() == Some("--tun-helper-cleanup") {
        if let Err(error) = tunnel::cleanup_helper() {
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(target_os = "windows")]
    if std::env::args().nth(1).as_deref() == Some("--tun-helper-ipc") {
        let _ = tunnel::helper(std::env::args().skip(2).collect());
        return;
    }
    #[cfg(target_os = "windows")]
    if std::env::args().nth(1).as_deref() == Some("--tunnel-diagnose") {
        std::process::exit(tunnel::diagnose());
    }
    #[cfg(target_os = "macos")]
    if std::env::args().nth(1).as_deref() == Some("--tun-helper-version") {
        println!("{}", tunnel::HELPER_VERSION);
        return;
    }
    #[cfg(target_os = "macos")]
    if std::env::args().nth(1).as_deref() == Some("--tun-helper-ipc") {
        if let Err(error) = tunnel::helper(std::env::args().skip(2).collect()) {
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(target_os = "macos")]
    if std::env::args().nth(1).as_deref() == Some("--tun-helper-cleanup") {
        if let Err(error) = tunnel::cleanup_helper() {
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(target_os = "windows")]
    let system_proxy_restore_error = system_proxy_windows::restore().err();
    #[cfg(target_os = "macos")]
    let system_proxy_restore_error = system_proxy_macos::restore().err();
    #[cfg(target_os = "macos")]
    let tunnel_cleanup_error = tunnel::cleanup_stale_session().err();
    #[cfg(target_os = "windows")]
    let tunnel_cleanup_error = tunnel::cleanup_stale_session().err();
    let application = application();
    #[cfg(target_os = "macos")]
    let dock_app: std::rc::Rc<std::cell::RefCell<Option<gpui::WeakEntity<FoxholeApp>>>> =
        Default::default();
    #[cfg(target_os = "macos")]
    application.on_reopen({
        let dock_app = dock_app.clone();
        move |cx| {
            if let Some(app) = dock_app.borrow().as_ref().and_then(|app| app.upgrade()) {
                show_window(app, cx);
            }
        }
    });
    application
        .with_assets(icons::Assets)
        .with_quit_mode(gpui::QuitMode::Explicit)
        .run(move |cx: &mut App| {
            #[cfg(target_os = "linux")]
            let (sender, receiver) = std::sync::mpsc::channel();
            let (proxy_ip, proxy_port) = proxy::load_local_settings();
            let app = cx.new(|cx| {
                let mut app = FoxholeApp {
                    page: Page::Overview,
                    locations: Vec::new(),
                    locations_busy: false,
                    locations_error: None,
                    account: None,
                    account_status: "Firefox sign-in has not been checked yet.".into(),
                    account_busy: false,
                    account_request: 0,
                    connection: None,
                    connecting: false,
                    cancel_connect: None,
                    disconnecting: false,
                    installing: false,
                    #[cfg(target_os = "linux")]
                    helper_installed: tunnel::installed(),
                    #[cfg(target_os = "windows")]
                    helper_installed: true,
                    #[cfg(target_os = "macos")]
                    helper_installed: tunnel::installed(),
                    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
                    helper_installed: false,
                    connection_error: {
                        #[cfg(target_os = "windows")]
                        {
                            system_proxy_restore_error.as_ref().map(|error| format!("Could not restore the previous system proxy: {error}").into())
                                .or_else(|| tunnel_cleanup_error.as_ref().map(|error| format!("Could not clean the previous tunnel session: {error}").into()))
                        }
                        #[cfg(target_os = "macos")]
                        {
                            system_proxy_restore_error.as_ref().map(|error| format!("Could not restore the previous system proxy: {error}").into())
                                .or_else(|| tunnel_cleanup_error.as_ref().map(|error| format!("Could not restore the previous Mac tunnel: {error}").into()))
                        }
                        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
                        { None }
                    },
                    use_system_proxy: {
                        #[cfg(target_os = "windows")]
                        { system_proxy_windows::preference() }
                        #[cfg(target_os = "macos")]
                        { system_proxy_macos::preference() }
                        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
                        { false }
                    },
                    proxy_ip: proxy_ip.clone(),
                    proxy_port: proxy_port.clone(),
                    proxy_config_error: None,
                    proxy_ip_focus: cx.focus_handle(),
                    proxy_port_focus: cx.focus_handle(),
                    selected: None,
                    routing_rules: routing::saved().unwrap_or_default(),
                    routing_draft: None,
                    routing_target: String::new(),
                    routing_target_focus: cx.focus_handle(),
                    routing_target_selected: false,
                    routing_action: 0,
                    #[cfg(target_os = "linux")]
                    app_launch_busy: false,
                    routing_status: None,
                    ping_busy: false,
                    ping_result: None,
                    ping_generation: 0,
                    latencies: std::collections::HashMap::new(),
                    whole_system: false,
                    public_ip: None,
                    ip_revealed: false,
                    available_update: None,
                    ip_request: 0,
                    ip_busy: false,
                    ip_error: None,
                    traffic: None,
                    speeds: (0, 0),
                    #[cfg(target_os = "linux")]
                    direct_traffic: None,
                    #[cfg(target_os = "linux")]
                    tray: {
                        use ksni::blocking::TrayMethods;
                        tray::Tray {
                            sender,
                            regions: Vec::new(),
                            active: None,
                        }
                        .spawn()
                        .ok()
                    },
                };
                app.refresh_regions(cx);
                app.refresh_ip(cx);
                app
            });
            #[cfg(target_os = "macos")]
            {
                *dock_app.borrow_mut() = Some(app.downgrade());
                let show_app = app.downgrade();
                cx.on_action(move |_: &ShowFoxhole, cx| {
                    if let Some(app) = show_app.upgrade() {
                        show_window(app, cx);
                    }
                });
                cx.on_action(|_: &QuitFoxhole, cx| cx.quit());
                cx.bind_keys([gpui::KeyBinding::new("cmd-q", QuitFoxhole, None)]);
                cx.set_menus([gpui::Menu {
                    name: "Foxray".into(),
                    disabled: false,
                    items: vec![
                        gpui::MenuItem::action("Show Foxray", ShowFoxhole),
                        gpui::MenuItem::action("Quit Foxray", QuitFoxhole),
                    ],
                }]);
                cx.set_dock_menu(vec![gpui::MenuItem::action("Show Foxray", ShowFoxhole)]);
            }
            show_window(app.clone(), cx);
            if option_env!("FOXRAY_RELEASE_REPO").is_some() {
                app.update(cx, |_, cx| {
                    cx.spawn(async move |this, cx| {
                        let update = cx.background_spawn(async { updates::available() }).await;
                        let _ = this.update(cx, |app, cx| {
                            app.available_update = update;
                            cx.notify();
                        });
                    })
                    .detach();
                });
            }
            let executor = cx.background_executor().clone();
            cx.spawn(async move |cx| {
                let mut last_sample = Instant::now();
                loop {
                    executor.timer(Duration::from_millis(200)).await;
                    let quit = cx.update(|cx| {
                        #[cfg(target_os = "linux")]
                        for action in receiver.try_iter() {
                            match action {
                                tray::Action::Show => show_window(app.clone(), cx),
                                tray::Action::SelectRegion(code) => {
                                    let connected = app.update(cx, |app, cx| {
                                        let connected = app.connection.is_some();
                                        app.select_region(code, cx);
                                        connected
                                    });
                                    if !connected {
                                        show_window(app.clone(), cx);
                                    }
                                }
                                tray::Action::Disconnect => {
                                    app.update(cx, |app, cx| app.disconnect(cx))
                                }
                                tray::Action::Quit => {
                                    cx.quit();
                                    return true;
                                }
                            }
                        }
                        if last_sample.elapsed() >= Duration::from_secs(1) {
                            app.update(cx, |app, cx| app.sample(cx));
                            last_sample = Instant::now();
                        }
                        false
                    });
                    if quit {
                        break;
                    }
                }
            })
            .detach();
        });
}
