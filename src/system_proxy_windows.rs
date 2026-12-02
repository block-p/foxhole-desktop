use std::{fs, io::Write, mem::size_of, net::SocketAddr, path::PathBuf, ptr};
use windows_sys::Win32::{
    Foundation::GlobalFree,
    NetworkManagement::Rras::{RASCONNW, RasEnumConnectionsW},
    Networking::WinInet::*,
};

const OPTIONS: [u32; 4] = [
    INTERNET_PER_CONN_FLAGS,
    INTERNET_PER_CONN_PROXY_SERVER,
    INTERNET_PER_CONN_PROXY_BYPASS,
    INTERNET_PER_CONN_AUTOCONFIG_URL,
];

fn path() -> Result<PathBuf, String> {
    Ok(crate::routing::config_dir()?.join("windows-proxy-restore.json"))
}

fn connections() -> Result<Vec<Option<String>>, String> {
    let entry_size = size_of::<RASCONNW>();
    let mut capacity = 1usize;
    let (list, count) = loop {
        let mut list = vec![RASCONNW::default(); capacity];
        for connection in &mut list {
            connection.dwSize = entry_size as u32;
        }
        let mut bytes = (entry_size * capacity) as u32;
        let mut count = 0u32;
        let result = unsafe { RasEnumConnectionsW(list.as_mut_ptr(), &mut bytes, &mut count) };
        if result == 0 {
            break (list, count as usize);
        }
        if result != 603 {
            return Err(format!(
                "Could not enumerate active network connections: {result}"
            ));
        }
        let required = (bytes as usize).div_ceil(entry_size);
        capacity = required.max(capacity.saturating_add(1));
    };
    let mut names = vec![None];
    for connection in list.into_iter().take(count) {
        let name = connection.szEntryName;
        let end = name.iter().position(|c| *c == 0).unwrap_or(name.len());
        let name = String::from_utf16_lossy(&name[..end]);
        if !name.is_empty() && !names.contains(&Some(name.clone())) {
            names.push(Some(name));
        }
    }
    Ok(names)
}

fn query(connection: Option<&str>) -> Result<serde_json::Value, String> {
    let mut name = connection.map(|value| value.encode_utf16().chain(Some(0)).collect::<Vec<_>>());
    let mut options = OPTIONS.map(|dw_option| INTERNET_PER_CONN_OPTIONW {
        dwOption: dw_option,
        ..Default::default()
    });
    let mut list = INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        pszConnection: name
            .as_mut()
            .map_or(ptr::null_mut(), |value| value.as_mut_ptr()),
        dwOptionCount: options.len() as u32,
        dwOptionError: 0,
        pOptions: options.as_mut_ptr(),
    };
    let mut len = list.dwSize;
    if unsafe {
        InternetQueryOptionW(
            ptr::null(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            (&mut list as *mut INTERNET_PER_CONN_OPTION_LISTW).cast(),
            &mut len,
        )
    } == 0
    {
        return Err(format!(
            "Could not read Windows proxy settings: {}",
            std::io::Error::last_os_error()
        ));
    }
    let flags = unsafe { options[0].Value.dwValue };
    let mut values = Vec::new();
    for option in &options[1..] {
        let value = unsafe { option.Value.pszValue };
        let string = if value.is_null() {
            String::new()
        } else {
            let mut size = 0;
            unsafe {
                while *value.add(size) != 0 {
                    size += 1;
                }
            }
            let result =
                String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(value, size) });
            unsafe {
                GlobalFree(value.cast());
            }
            result
        };
        values.push(string);
    }
    Ok(
        serde_json::json!({"flags": flags, "server": values[0], "bypass": values[1], "pac": values[2]}),
    )
}

fn set(connection: Option<&str>, value: &serde_json::Value) -> Result<(), String> {
    let mut name = connection.map(|value| value.encode_utf16().chain(Some(0)).collect::<Vec<_>>());
    let flags = value["flags"].as_u64().ok_or("Invalid proxy flags")? as u32;
    let strings = ["server", "bypass", "pac"].map(|key| {
        value[key]
            .as_str()
            .unwrap_or("")
            .encode_utf16()
            .chain(Some(0))
            .collect::<Vec<_>>()
    });
    let mut options = OPTIONS.map(|dw_option| INTERNET_PER_CONN_OPTIONW {
        dwOption: dw_option,
        ..Default::default()
    });
    options[0].Value.dwValue = flags;
    for (option, text) in options[1..].iter_mut().zip(strings.iter()) {
        option.Value.pszValue = text.as_ptr() as *mut u16;
    }
    let list = INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        pszConnection: name
            .as_mut()
            .map_or(ptr::null_mut(), |value| value.as_mut_ptr()),
        dwOptionCount: options.len() as u32,
        dwOptionError: 0,
        pOptions: options.as_mut_ptr(),
    };
    if unsafe {
        InternetSetOptionW(
            ptr::null(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            (&list as *const INTERNET_PER_CONN_OPTION_LISTW).cast(),
            list.dwSize,
        )
    } == 0
    {
        return Err(format!(
            "Could not set Windows proxy: {}",
            std::io::Error::last_os_error()
        ));
    }
    let notified = unsafe {
        InternetSetOptionW(
            ptr::null(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            ptr::null(),
            0,
        )
    };
    if notified == 0 {
        return Err(format!(
            "Could not notify Windows about proxy settings: {}",
            std::io::Error::last_os_error()
        ));
    }
    let refreshed =
        unsafe { InternetSetOptionW(ptr::null(), INTERNET_OPTION_REFRESH, ptr::null(), 0) };
    if refreshed == 0 {
        return Err(format!(
            "Could not refresh Windows proxy settings: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

pub struct SystemProxy;
impl SystemProxy {
    pub fn enable(address: SocketAddr) -> Result<Self, String> {
        restore()?;
        let names = connections()?;
        let server = address.to_string();
        let installed = serde_json::json!({"flags": PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY, "server": server, "bypass": "<local>", "pac": ""});
        let mut entries = Vec::new();
        for name in names {
            entries.push(serde_json::json!({"connection": name, "previous": query(name.as_deref())?, "installed": installed}));
        }
        let file = path()?;
        fs::create_dir_all(file.parent().ok_or("Invalid config directory")?)
            .map_err(|e| e.to_string())?;
        let temporary = file.with_extension(format!("tmp-{}", std::process::id()));
        let mut output = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
            .map_err(|e| e.to_string())?;
        let bytes = serde_json::to_vec(&entries).map_err(|e| e.to_string())?;
        if let Err(error) = output.write_all(&bytes).and_then(|_| output.sync_all()) {
            drop(output);
            let _ = fs::remove_file(&temporary);
            return Err(error.to_string());
        }
        drop(output);
        fs::rename(&temporary, &file).map_err(|error| {
            let _ = fs::remove_file(&temporary);
            error.to_string()
        })?;
        for entry in &entries {
            if let Err(error) = set(entry["connection"].as_str(), &installed) {
                let cleanup = restore();
                return Err(match cleanup {
                    Ok(()) => error,
                    Err(e) => format!("{error}; proxy restoration failed: {e}"),
                });
            }
        }
        Ok(Self)
    }

    pub fn disable(self) -> Result<(), String> {
        restore()
    }
}

pub fn restore() -> Result<(), String> {
    let file = path()?;
    let bytes = match fs::read(&file) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.to_string()),
    };
    let journal: Vec<serde_json::Value> =
        serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    for entry in &journal {
        let name = entry["connection"].as_str();
        let current = query(name)?;
        if current == entry["installed"] {
            set(name, &entry["previous"])?;
        }
    }
    fs::remove_file(file).map_err(|e| e.to_string())
}
impl Drop for SystemProxy {
    fn drop(&mut self) {
        let _ = restore();
    }
}

pub fn preference() -> bool {
    crate::routing::config_dir()
        .ok()
        .and_then(|dir| fs::read_to_string(dir.join("windows-system-proxy-enabled")).ok())
        .is_some_and(|value| value.trim() == "1")
}

pub fn save_preference(enabled: bool) -> Result<(), String> {
    let dir = crate::routing::config_dir()?;
    fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
    fs::write(
        dir.join("windows-system-proxy-enabled"),
        if enabled { "1" } else { "0" },
    )
    .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct RestoreOriginal(serde_json::Value);
    impl Drop for RestoreOriginal {
        fn drop(&mut self) {
            let _ = set(None, &self.0);
        }
    }

    #[test]
    #[ignore = "temporarily changes the current user's Windows proxy"]
    fn restores_previous_settings_and_preserves_manual_changes() {
        let directory = std::env::temp_dir().join(format!("foxray-proxy-test-{:016x}", rand::random::<u64>()));
        fs::create_dir(&directory).unwrap();
        // This ignored test runs in its own process on the disposable Windows runner.
        unsafe { std::env::set_var("XDG_CONFIG_HOME", &directory); }
        let original = query(None).expect("Could not capture original proxy");
        let _restore = RestoreOriginal(original.clone());

        let proxy = SystemProxy::enable("127.0.0.1:19080".parse().unwrap()).unwrap();
        assert_eq!(query(None).unwrap()["server"], "127.0.0.1:19080");
        proxy.disable().unwrap();
        assert_eq!(query(None).unwrap(), original);

        let pac = serde_json::json!({
            "flags": PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_PROXY_URL | PROXY_TYPE_AUTO_DETECT,
            "server": "",
            "bypass": "",
            "pac": "http://127.0.0.1:19082/proxy.pac",
        });
        set(None, &pac).unwrap();
        let proxy = SystemProxy::enable("127.0.0.1:19080".parse().unwrap()).unwrap();
        proxy.disable().unwrap();
        assert_eq!(query(None).unwrap(), pac);
        set(None, &original).unwrap();

        let proxy = SystemProxy::enable("127.0.0.1:19080".parse().unwrap()).unwrap();
        let mut manual = query(None).unwrap();
        manual["server"] = "127.0.0.1:19081".into();
        set(None, &manual).unwrap();
        proxy.disable().unwrap();
        assert_eq!(query(None).unwrap(), manual);
        let _ = fs::remove_dir_all(directory);
    }
}
