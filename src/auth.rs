use crate::account::FirefoxAccount;
#[cfg(any(target_os = "android", not(target_os = "ios")))]
use base64::{Engine as _, engine::general_purpose::STANDARD};
#[cfg(any(target_os = "android", not(target_os = "ios")))]
use hkdf::Hkdf;
#[cfg(any(target_os = "android", not(target_os = "ios")))]
use hmac::{Hmac, Mac};
#[cfg(any(target_os = "android", not(target_os = "ios")))]
use rand::RngCore;
use serde_json::{Value, json};
#[cfg(any(target_os = "android", not(target_os = "ios")))]
use sha2::{Digest, Sha256};
#[cfg(any(target_os = "android", not(target_os = "ios")))]
use std::time::{SystemTime, UNIX_EPOCH};
#[cfg(any(target_os = "android", not(target_os = "ios")))]
use zeroize::Zeroizing;

#[cfg(any(target_os = "android", not(target_os = "ios")))]
type HmacSha256 = Hmac<Sha256>;

pub const SESSION_INVALID: &str = "Mozilla sign-in session is invalid. Sign in to Firefox again.";

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn is_invalid_session(status: u16, document: &Value) -> bool {
    status == 401 && document["errno"].as_u64() == Some(110)
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
const API_HOST: &str = "api.accounts.firefox.com";
#[cfg(not(any(target_os = "android", target_os = "ios")))]
const API_URL: &str = "https://api.accounts.firefox.com/v1/oauth/token";
#[cfg(not(any(target_os = "android", target_os = "ios")))]
const CLIENT_ID: &str = "5882386c6d801776";
#[cfg(not(any(target_os = "android", target_os = "ios")))]
const SCOPE: &str = "profile https://identity.mozilla.com/apps/vpn";

#[cfg(target_os = "android")]
const API_HOST: &str = "api.accounts.firefox.com";
#[cfg(target_os = "android")]
const API_URL: &str = "https://api.accounts.firefox.com";
#[cfg(target_os = "android")]
const CLIENT_ID: &str = "5882386c6d801776";
#[cfg(target_os = "android")]
const SCOPE: &str = "profile https://identity.mozilla.com/apps/vpn";

/// Obtains a Mozilla VPN pass using the platform's verified account credential.
/// Android and desktop exchange a Firefox session for the VPN-scoped OAuth token.
pub fn request_vpn_token(account: &FirefoxAccount) -> Result<crate::guardian::Pass, String> {
    #[cfg(target_os = "android")]
    {
        let access_token = Zeroizing::new(exchange_fxa_access_token(account.auth_token.as_str())?);
        crate::guardian::fetch_pass(access_token.as_str())
    }
    #[cfg(target_os = "ios")]
    {
        crate::guardian::fetch_pass(account.auth_token.as_str())
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let session = Zeroizing::new(decode_hex(&account.auth_token)?);
        let mut material = Zeroizing::new([0u8; 64]);
        Hkdf::<Sha256>::new(None, session.as_slice())
            .expand(b"identity.mozilla.com/picl/v1/sessionToken", &mut *material)
            .map_err(|_| "Could not derive Firefox sign-in credentials.".to_owned())?;
        let id = hex(&material[..32]);
        let key = &material[32..];
        let body = json!({
        "client_id": CLIENT_ID,
        "grant_type": "fxa-credentials",
        "scope": SCOPE,
        "ttl": 86400
        })
        .to_string();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "System clock is set before 1970.".to_owned())?
            .as_secs();
        let mut nonce_bytes = [0u8; 6];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = STANDARD.encode(nonce_bytes);
        let payload = format!("hawk.1.payload\napplication/json\n{body}\n");
        let hash = STANDARD.encode(Sha256::digest(payload.as_bytes()));
        let normalized = format!(
            "hawk.1.header\n{now}\n{nonce}\nPOST\n/v1/oauth/token\n{API_HOST}\n443\n{hash}\n\n"
        );
        let mut mac = HmacSha256::new_from_slice(key)
            .map_err(|_| "Could not sign the Mozilla request.".to_owned())?;
        mac.update(normalized.as_bytes());
        let signature = STANDARD.encode(mac.finalize().into_bytes());
        let authorization = format!(
            "Hawk id=\"{id}\", ts=\"{now}\", nonce=\"{nonce}\", hash=\"{hash}\", mac=\"{signature}\""
        );
        let response = crate::http::post_json(
            API_URL,
            &[
                ("Content-Type", "application/json"),
                ("Authorization", &authorization),
            ],
            body.as_bytes(),
        )?;
        let status = response.status;
        let document: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
        if !(200..300).contains(&status) {
            if is_invalid_session(status, &document) {
                return Err(SESSION_INVALID.into());
            }
            let message = document
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("Mozilla did not issue a VPN access token.");
            return Err(format!("Mozilla sign-in failed (HTTP {status}): {message}"));
        }
        let access_token = document
            .get("access_token")
            .and_then(Value::as_str)
            .ok_or("Mozilla replied without a VPN access token.")?;
        let access_token = Zeroizing::new(access_token.to_owned());
        crate::guardian::fetch_pass(&access_token)
    }
}

#[cfg(all(test, not(any(target_os = "android", target_os = "ios"))))]
mod session_error_tests {
    use super::*;

    #[test]
    fn only_explicit_session_rejection_requires_sign_in() {
        assert!(is_invalid_session(401, &json!({"errno": 110})));
        assert!(!is_invalid_session(401, &json!({"errno": 111})));
        assert!(!is_invalid_session(403, &json!({"errno": 110})));
        assert!(!is_invalid_session(503, &Value::Null));
    }
}

#[cfg(target_os = "android")]
pub fn valid_fxa_session_token(token: &str) -> bool {
    token.len() == 64 && token.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(target_os = "android")]
pub fn fxa_session_verified(session_token: &str) -> Result<bool, String> {
    let status = fxa_request(session_token, "GET", "/v1/session/status", None)?;
    let details = status.get("details").unwrap_or(&Value::Null);
    Ok(
        status.get("state").and_then(Value::as_str) == Some("verified")
            && details.get("accountEmailVerified").and_then(Value::as_bool) != Some(false)
            && details
                .get("sessionVerificationMeetsMinimumAAL")
                .and_then(Value::as_bool)
                != Some(false),
    )
}

#[cfg(target_os = "android")]
fn exchange_fxa_access_token(session_token: &str) -> Result<String, String> {
    let body = json!({
        "client_id": CLIENT_ID,
        "grant_type": "fxa-credentials",
        "scope": SCOPE,
        "ttl": 86400
    })
    .to_string();
    let document = fxa_request(
        session_token,
        "POST",
        "/v1/oauth/token",
        Some(body.as_bytes()),
    )?;
    document
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|token| {
            (16..=8192).contains(&token.len())
                && token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._~+/-=".contains(&b))
        })
        .map(str::to_owned)
        .ok_or_else(|| "Mozilla did not issue a VPN-scoped access token.".to_owned())
}

#[cfg(target_os = "android")]
fn fxa_request(
    session_token: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> Result<Value, String> {
    if !valid_fxa_session_token(session_token) {
        return Err("Mozilla sign-in needs to be completed again.".into());
    }
    let session = Zeroizing::new(decode_hex(session_token)?);
    let mut material = Zeroizing::new([0u8; 64]);
    Hkdf::<Sha256>::new(None, session.as_slice())
        .expand(b"identity.mozilla.com/picl/v1/sessionToken", &mut *material)
        .map_err(|_| "Could not derive Firefox sign-in credentials.".to_owned())?;
    let id = hex(&material[..32]);
    let key = &material[32..];
    let mut timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "System clock is set before 1970.".to_owned())?
        .as_secs();
    for attempt in 0..2 {
        let authorization = hawk_authorization(method, path, body, &id, key, timestamp)?;
        let mut headers = vec![("Authorization", authorization.as_str())];
        if body.is_some() {
            headers.push(("Content-Type", "application/json"));
        }
        let response = if let Some(body) = body {
            crate::http::post_json(&format!("{API_URL}{path}"), &headers, body)?
        } else {
            crate::http::get(&format!("{API_URL}{path}"), &headers)?
        };
        let document: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
        if (200..300).contains(&response.status) {
            return Ok(document);
        }
        if attempt == 0 && document.get("errno").and_then(Value::as_u64) == Some(111) {
            if let Some(server_time) = document.get("serverTime").and_then(Value::as_u64) {
                timestamp = server_time;
                continue;
            }
        }
        return Err(format!(
            "Mozilla account server refused the request (HTTP {}).",
            response.status
        ));
    }
    Err("Mozilla account server refused the request.".into())
}

#[cfg(target_os = "android")]
fn hawk_authorization(
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    id: &str,
    key: &[u8],
    timestamp: u64,
) -> Result<String, String> {
    let mut nonce_bytes = [0u8; 6];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = STANDARD.encode(nonce_bytes);
    let hash = body
        .map(|body| {
            let mut payload = b"hawk.1.payload\napplication/json\n".to_vec();
            payload.extend_from_slice(body);
            payload.push(b'\n');
            STANDARD.encode(Sha256::digest(payload))
        })
        .unwrap_or_default();
    let normalized = format!(
        "hawk.1.header\n{timestamp}\n{nonce}\n{method}\n{path}\n{API_HOST}\n443\n{hash}\n\n"
    );
    let mut mac =
        HmacSha256::new_from_slice(key).map_err(|_| "Could not sign the Mozilla request.")?;
    mac.update(normalized.as_bytes());
    let signature = STANDARD.encode(mac.finalize().into_bytes());
    Ok(if hash.is_empty() {
        format!("Hawk id=\"{id}\", ts=\"{timestamp}\", nonce=\"{nonce}\", mac=\"{signature}\"")
    } else {
        format!(
            "Hawk id=\"{id}\", ts=\"{timestamp}\", nonce=\"{nonce}\", hash=\"{hash}\", mac=\"{signature}\""
        )
    })
}

#[cfg(not(target_os = "ios"))]
fn decode_hex(value: &str) -> Result<Vec<u8>, String> {
    if value.len() % 2 != 0 {
        return Err("Firefox sign-in token has an invalid format.".into());
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair)
                .map_err(|_| "Firefox sign-in token has an invalid format.")?;
            u8::from_str_radix(pair, 16)
                .map_err(|_| "Firefox sign-in token has an invalid format.".into())
        })
        .collect()
}

#[cfg(not(target_os = "ios"))]
fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    output
}
