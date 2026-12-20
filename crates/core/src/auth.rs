//! Standalone Microsoft/Xbox Live authentication using OAuth2 Device Code flow
//! (`https://www.microsoft.com/link` + terminal QR code) and ES256-signed XSTS exchange.
//!
//! Zero coupling to external launchers. An optional `--preauth <path>` loader is kept
//! strictly as an explicit override for power users.

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use directories::ProjectDirs;
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use p256::elliptic_curve::rand_core::OsRng;
use qrcode::QrCode;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Public MSA client ID for Minecraft Bedrock (Nintendo Switch), which permits
/// standard OAuth2 device-code browser sign-in (`microsoft.com/link`) without
/// first-party pre-authorization consent errors.
pub const MSA_CLIENT_ID: &str = "00000000441cc96b";
pub const MSA_SCOPE: &str = "service::user.auth.xboxlive.com::MBI_SSL";
pub const MSA_CONNECT_URL: &str = "https://login.live.com/oauth20_connect.srf";
pub const MSA_TOKEN_URL: &str = "https://login.live.com/oauth20_token.srf";
pub const XBL_DEVICE_AUTH_URL: &str = "https://device.auth.xboxlive.com/device/authenticate";
pub const XBL_USER_AUTH_URL: &str = "https://user.auth.xboxlive.com/user/authenticate";
pub const XBL_XSTS_AUTH_URL: &str = "https://xsts.auth.xboxlive.com/xsts/authorize";
pub const XBL_REALMS_RP: &str = "https://pocket.realms.minecraft.net/";
pub const XBL_PLAYFAB_RP: &str = "https://b980a380.minecraft.playfabapi.com/";
const XAL_UA: &str = "XAL Xbox Live Game (Windows; SDK; 1.0.0.0)";
const FILETIME_UNIX_DIFF_SECS: i64 = 11_644_473_600;
const REFRESH_MARGIN_SECS: i64 = 300;

/// In-memory Xbox Live tokens required for Realms and PlayFab authentication.
/// `Debug` intentionally redacts all secret values.
pub struct AuthTokens {
    pub realms_uhs: String,
    realms_token: String,
    pub realms_expiry: Option<String>,
    pub sisu_uhs: String,
    sisu_token: String,
    pub sisu_expiry: Option<String>,
    pub gamertag: Option<String>,
}

impl std::fmt::Debug for AuthTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthTokens")
            .field("gamertag", &self.gamertag)
            .field("realms_uhs", &"<redacted>")
            .field("realms_token", &"<redacted>")
            .field("realms_expiry", &self.realms_expiry)
            .field("sisu_uhs", &"<redacted>")
            .field("sisu_token", &"<redacted>")
            .field("sisu_expiry", &self.sisu_expiry)
            .finish()
    }
}

impl AuthTokens {
    pub fn realms_auth_header(&self) -> String {
        format!("XBL3.0 x={};{}", self.realms_uhs, self.realms_token)
    }

    pub fn playfab_xbox_token(&self) -> String {
        format!("XBL3.0 x={};{}", self.sisu_uhs, self.sisu_token)
    }

    pub fn check_expiry(&self) -> Result<()> {
        check_iso_expiry("realms", self.realms_expiry.as_deref())?;
        check_iso_expiry("playfab", self.sisu_expiry.as_deref())?;
        Ok(())
    }

    pub fn remaining_summary(&self) -> String {
        let user = self
            .gamertag
            .as_deref()
            .map(|g| format!("{g} | "))
            .unwrap_or_default();
        format!(
            "{user}{}, {}",
            fmt_remaining("realms", self.realms_expiry.as_deref()),
            fmt_remaining("playfab", self.sisu_expiry.as_deref())
        )
    }
}

/// On-disk standalone session stored with `0600` permissions on Unix.
#[derive(Serialize, Deserialize)]
pub struct StoredSession {
    pub device_id: String,
    /// Raw 32-byte ECDSA P-256 private scalar, base64-encoded.
    pub device_key_b64: String,
    pub msa_refresh_token: String,
    pub gamertag: Option<String>,
    pub realms_uhs: Option<String>,
    pub realms_token: Option<String>,
    pub realms_expiry: Option<String>,
    pub playfab_uhs: Option<String>,
    pub playfab_token: Option<String>,
    pub playfab_expiry: Option<String>,
}

impl StoredSession {
    pub fn default_path() -> Result<PathBuf> {
        let dirs = ProjectDirs::from("", "", "rpack")
            .context("Could not determine OS data directory for rpack session")?;
        Ok(dirs.data_local_dir().join("auth.json"))
    }

    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("Not signed in (missing {}). Run `rpack login`.", path.display()))?;
        serde_json::from_str(&raw)
            .with_context(|| format!("Invalid session JSON in {}", path.display()))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let body = serde_json::to_vec_pretty(self)?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, &body)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn delete(path: &Path) -> Result<bool> {
        if path.exists() {
            std::fs::remove_file(path)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn cached_tokens_fresh(&self) -> Option<AuthTokens> {
        let (r_uhs, r_tok, r_exp) = (
            self.realms_uhs.as_ref()?,
            self.realms_token.as_ref()?,
            self.realms_expiry.as_deref()?,
        );
        let (p_uhs, p_tok, p_exp) = (
            self.playfab_uhs.as_ref()?,
            self.playfab_token.as_ref()?,
            self.playfab_expiry.as_deref()?,
        );
        if !is_fresh(r_exp, REFRESH_MARGIN_SECS) || !is_fresh(p_exp, REFRESH_MARGIN_SECS) {
            return None;
        }
        Some(AuthTokens {
            realms_uhs: r_uhs.clone(),
            realms_token: r_tok.clone(),
            realms_expiry: Some(r_exp.to_string()),
            sisu_uhs: p_uhs.clone(),
            sisu_token: p_tok.clone(),
            sisu_expiry: Some(p_exp.to_string()),
            gamertag: self.gamertag.clone(),
        })
    }
}

/// Device-code prompt returned by Microsoft Live OAuth2.
#[derive(Clone, Debug)]
pub struct DeviceCodePrompt {
    pub user_code: String,
    pub device_code: String,
    pub verification_uri: String,
    pub direct_uri: String,
    pub interval_secs: u64,
    pub expires_in_secs: u64,
}

#[derive(Deserialize)]
struct ConnectResponse {
    device_code: String,
    user_code: String,
    verification_uri: String,
    interval: Option<u64>,
    expires_in: Option<u64>,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: Option<String>,
    refresh_token: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct XblTokenResponse {
    token: Option<String>,
    not_after: Option<String>,
    display_claims: Option<DisplayClaims>,
}

#[derive(Deserialize)]
struct DisplayClaims {
    #[serde(default)]
    xui: Vec<XuiClaim>,
}

#[derive(Deserialize)]
struct XuiClaim {
    uhs: Option<String>,
    gtg: Option<String>,
}

/// Render a compact, seamless ANSI terminal QR code (dark modules on white quiet zone).
/// Uses explicit foreground/background colors on half-blocks to eliminate font grid gaps.
pub fn render_qr(url: &str) -> Option<String> {
    let code = QrCode::new(url.as_bytes()).ok()?;
    let colors = code.to_colors();
    let w = code.width();
    let q = 2usize; // 2-module quiet zone keeps the QR compact while remaining scannable.
    let total_w = w + q * 2;
    let total_h = w + q * 2;

    let is_dark = |x: usize, y: usize| -> bool {
        if x < q || y < q || x >= w + q || y >= w + q {
            return false;
        }
        matches!(colors[(y - q) * w + (x - q)], qrcode::Color::Dark)
    };

    let mut out = String::new();
    let mut y = 0usize;
    while y < total_h {
        for x in 0..total_w {
            let top = is_dark(x, y);
            let bot = if y + 1 < total_h { is_dark(x, y + 1) } else { false };
            match (top, bot) {
                (true, true) => out.push_str("\x1b[40m \x1b[0m"),
                (false, false) => out.push_str("\x1b[107m \x1b[0m"),
                (true, false) => out.push_str("\x1b[30;107m▀\x1b[0m"),
                (false, true) => out.push_str("\x1b[30;107m▄\x1b[0m"),
            }
        }
        out.push('\n');
        y += 2;
    }
    Some(out)
}

/// Step 1: Request a Microsoft/Xbox device code (`microsoft.com/link`).
pub async fn start_device_code(client: &reqwest::Client) -> Result<DeviceCodePrompt> {
    let form = format!(
        "client_id={MSA_CLIENT_ID}&scope={}&response_type=device_code",
        url_encode(MSA_SCOPE)
    );
    let resp = client
        .post(MSA_CONNECT_URL)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Accept", "application/json")
        .body(form)
        .send()
        .await
        .context("Failed requesting Microsoft device code")?;
    let status = resp.status();
    let bytes = resp.bytes().await?;
    if !status.is_success() {
        let snippet = String::from_utf8_lossy(&bytes);
        bail!(
            "Device code request failed: HTTP {status} {}",
            &snippet[..snippet.len().min(250)]
        );
    }
    let parsed: ConnectResponse =
        serde_json::from_slice(&bytes).context("Invalid JSON from oauth20_connect.srf")?;
    let direct_uri = format!(
        "https://login.live.com/oauth20_remoteconnect.srf?otc={}",
        url_encode(&parsed.user_code)
    );
    Ok(DeviceCodePrompt {
        user_code: parsed.user_code,
        device_code: parsed.device_code,
        verification_uri: parsed.verification_uri,
        direct_uri,
        interval_secs: parsed.interval.unwrap_or(5).max(2),
        expires_in_secs: parsed.expires_in.unwrap_or(900),
    })
}

/// Step 2: Poll until the user authorizes in browser or the code expires.
pub async fn poll_device_code(
    client: &reqwest::Client,
    prompt: &DeviceCodePrompt,
) -> Result<(String, String)> {
    let deadline = Utc::now() + ChronoDuration::seconds(prompt.expires_in_secs as i64);
    let mut interval = prompt.interval_secs;
    loop {
        if Utc::now() >= deadline {
            bail!("Device code expired before authorization completed. Run `rpack login` again.");
        }
        tokio::time::sleep(Duration::from_secs(interval)).await;
        let form = format!(
            "client_id={MSA_CLIENT_ID}&grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code={}",
            url_encode(&prompt.device_code)
        );
        let resp = client
            .post(MSA_TOKEN_URL)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Accept", "application/json")
            .body(form)
            .send()
            .await
            .context("Failed polling Microsoft token endpoint")?;
        let bytes = resp.bytes().await?;
        let parsed: TokenResponse =
            serde_json::from_slice(&bytes).context("Invalid JSON from oauth20_token.srf")?;

        if let (Some(access), Some(refresh)) = (parsed.access_token, parsed.refresh_token) {
            return Ok((access, refresh));
        }

        match parsed.error.as_deref() {
            Some("authorization_pending") => continue,
            Some("slow_down") => {
                interval = (interval + 2).min(15);
                continue;
            }
            Some("authorization_declined") => bail!("Authorization was declined by the user."),
            Some("expired_token") => bail!("Device code expired. Run `rpack login` again."),
            Some(other) => {
                bail!(
                    "Microsoft token error: {other} {}",
                    parsed.error_description.unwrap_or_default()
                );
            }
            None => bail!("Unexpected response from oauth20_token.srf"),
        }
    }
}

/// Complete standalone interactive sign-in and save session to `path`.
pub async fn login_and_save(client: &reqwest::Client, path: &Path) -> Result<AuthTokens> {
    let prompt = start_device_code(client).await?;
    println!("Sign in to your Microsoft / Xbox account:");
    println!("  1. Open:  {}", prompt.verification_uri);
    println!("  2. Code:  {}", prompt.user_code);
    println!("  Or scan this QR code / open: {}", prompt.direct_uri);
    if let Some(qr) = render_qr(&prompt.direct_uri) {
        println!("\n{qr}");
    }
    println!(
        "Waiting for authorization (expires in {} min)...",
        prompt.expires_in_secs / 60
    );

    let (access_token, refresh_token) = poll_device_code(client, &prompt).await?;

    // Reuse existing device identity if present, otherwise generate a fresh P-256 identity.
    let (device_id, signing_key) = match StoredSession::load(path).ok().and_then(|s| {
        let key = decode_signing_key(&s.device_key_b64).ok()?;
        Some((s.device_id, key))
    }) {
        Some(pair) => pair,
        None => {
            let id = format!("{{{}}}", uuid::Uuid::new_v4());
            let key = SigningKey::random(&mut OsRng);
            (id, key)
        }
    };

    let (session, tokens) =
        exchange_xbl_tokens(client, &device_id, &signing_key, &access_token, &refresh_token).await?;
    session.save(path)?;
    Ok(tokens)
}

/// Load standalone session tokens, silently refreshing with `refresh_token` if needed.
pub async fn load_or_refresh_session(client: &reqwest::Client, path: &Path) -> Result<AuthTokens> {
    let session = StoredSession::load(path)?;
    if let Some(fresh) = session.cached_tokens_fresh() {
        return Ok(fresh);
    }

    let signing_key = decode_signing_key(&session.device_key_b64)
        .context("Corrupt device key in session; run `rpack login` again.")?;
    let (access_token, new_refresh) =
        refresh_msa_token(client, &session.msa_refresh_token).await?;
    let (updated, tokens) = exchange_xbl_tokens(
        client,
        &session.device_id,
        &signing_key,
        &access_token,
        &new_refresh,
    )
    .await?;
    updated.save(path)?;
    Ok(tokens)
}

async fn refresh_msa_token(client: &reqwest::Client, refresh_token: &str) -> Result<(String, String)> {
    let form = format!(
        "client_id={MSA_CLIENT_ID}&grant_type=refresh_token&refresh_token={}&scope={}",
        url_encode(refresh_token),
        url_encode(MSA_SCOPE)
    );
    let resp = client
        .post(MSA_TOKEN_URL)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Accept", "application/json")
        .body(form)
        .send()
        .await
        .context("Failed refreshing Microsoft token")?;
    let status = resp.status();
    let bytes = resp.bytes().await?;
    let parsed: TokenResponse =
        serde_json::from_slice(&bytes).context("Invalid JSON during token refresh")?;
    if !status.is_success() || parsed.error.is_some() {
        bail!(
            "Microsoft token refresh failed ({status}): {:?} {}. Run `rpack login` again.",
            parsed.error,
            parsed.error_description.unwrap_or_default()
        );
    }
    let access = parsed
        .access_token
        .context("Refresh response missing access_token")?;
    let refresh = parsed
        .refresh_token
        .unwrap_or_else(|| refresh_token.to_string());
    Ok((access, refresh))
}

async fn exchange_xbl_tokens(
    client: &reqwest::Client,
    device_id: &str,
    signing_key: &SigningKey,
    msa_access_token: &str,
    msa_refresh_token: &str,
) -> Result<(StoredSession, AuthTokens)> {
    let proof_key = proof_key_jwk(signing_key);

    // 1. Device authentication (ProofOfPossession).
    let dev_resp: XblTokenResponse = xbl_post(
        client,
        signing_key,
        XBL_DEVICE_AUTH_URL,
        &json!({
            "RelyingParty": "http://auth.xboxlive.com",
            "TokenType": "JWT",
            "Properties": {
                "AuthMethod": "ProofOfPossession",
                "Id": device_id,
                "DeviceType": "Win32",
                "Version": "10.0.22631",
                "ProofKey": proof_key,
            }
        }),
    )
    .await
    .context("Xbox device authentication failed")?;
    let device_token = dev_resp
        .token
        .context("Xbox device auth missing Token")?;

    // 2. User authentication using the MSA access token.
    let user_resp: XblTokenResponse = xbl_post(
        client,
        signing_key,
        XBL_USER_AUTH_URL,
        &json!({
            "RelyingParty": "http://auth.xboxlive.com",
            "TokenType": "JWT",
            "Properties": {
                "AuthMethod": "RPS",
                "SiteName": "user.auth.xboxlive.com",
                "RpsTicket": format!("t={msa_access_token}"),
            }
        }),
    )
    .await
    .context("Xbox user authentication failed")?;
    let user_token = user_resp.token.context("Xbox user auth missing Token")?;

    // 3. Mint device-bound XSTS tokens for Realms and PlayFab.
    let realms_xsts = mint_xsts(client, signing_key, &device_token, &user_token, &proof_key, XBL_REALMS_RP)
        .await
        .context("XSTS authorization for Realms failed")?;
    let playfab_xsts = mint_xsts(client, signing_key, &device_token, &user_token, &proof_key, XBL_PLAYFAB_RP)
        .await
        .context("XSTS authorization for PlayFab failed")?;

    let (realms_token, realms_uhs, realms_expiry, gtg_r) = unpack_xsts(realms_xsts, "Realms")?;
    let (playfab_token, playfab_uhs, playfab_expiry, gtg_p) = unpack_xsts(playfab_xsts, "PlayFab")?;
    let gamertag = gtg_r.or(gtg_p);

    let session = StoredSession {
        device_id: device_id.to_string(),
        device_key_b64: B64.encode(signing_key.to_bytes()),
        msa_refresh_token: msa_refresh_token.to_string(),
        gamertag: gamertag.clone(),
        realms_uhs: Some(realms_uhs.clone()),
        realms_token: Some(realms_token.clone()),
        realms_expiry: realms_expiry.clone(),
        playfab_uhs: Some(playfab_uhs.clone()),
        playfab_token: Some(playfab_token.clone()),
        playfab_expiry: playfab_expiry.clone(),
    };
    let tokens = AuthTokens {
        realms_uhs,
        realms_token,
        realms_expiry,
        sisu_uhs: playfab_uhs,
        sisu_token: playfab_token,
        sisu_expiry: playfab_expiry,
        gamertag,
    };
    Ok((session, tokens))
}

async fn mint_xsts(
    client: &reqwest::Client,
    signing_key: &SigningKey,
    device_token: &str,
    user_token: &str,
    proof_key: &serde_json::Value,
    relying_party: &str,
) -> Result<XblTokenResponse> {
    xbl_post(
        client,
        signing_key,
        XBL_XSTS_AUTH_URL,
        &json!({
            "RelyingParty": relying_party,
            "TokenType": "JWT",
            "Properties": {
                "SandboxId": "RETAIL",
                "UserTokens": [user_token],
                "DeviceToken": device_token,
                "ProofKey": proof_key,
            }
        }),
    )
    .await
}

fn unpack_xsts(
    resp: XblTokenResponse,
    label: &str,
) -> Result<(String, String, Option<String>, Option<String>)> {
    let token = resp
        .token
        .with_context(|| format!("{label} XSTS response missing Token"))?;
    let xui = resp
        .display_claims
        .and_then(|c| c.xui.into_iter().next())
        .with_context(|| format!("{label} XSTS response missing DisplayClaims.xui"))?;
    let uhs = xui
        .uhs
        .with_context(|| format!("{label} XSTS response missing uhs"))?;
    Ok((token, uhs, resp.not_after, xui.gtg))
}

async fn xbl_post<T: for<'de> Deserialize<'de>>(
    client: &reqwest::Client,
    signing_key: &SigningKey,
    url: &str,
    payload: &serde_json::Value,
) -> Result<T> {
    let body = serde_json::to_vec(payload)?;
    let parsed_url = url::Url::parse(url)?;
    let path = parsed_url.path();
    let sig = sign_xbox_request(signing_key, "POST", path, &body);

    let resp = client
        .post(url)
        .header("User-Agent", XAL_UA)
        .header("Content-Type", "application/json")
        .header("x-xbl-contract-version", "1")
        .header("Signature", sig)
        .body(body)
        .send()
        .await?;
    let status = resp.status();
    let bytes = resp.bytes().await?;
    if !status.is_success() {
        let xerr = resp_xerr(&bytes);
        let snippet = String::from_utf8_lossy(&bytes);
        bail!(
            "Xbox Live {url} failed: HTTP {status}{xerr} {}",
            &snippet[..snippet.len().min(200)]
        );
    }
    serde_json::from_slice(&bytes).with_context(|| format!("Invalid JSON from {url}"))
}

fn resp_xerr(bytes: &[u8]) -> String {
    serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()
        .and_then(|v| v.get("XErr").and_then(|x| x.as_u64()))
        .map(|code| format!(" (XErr={code})"))
        .unwrap_or_default()
}

fn decode_signing_key(b64: &str) -> Result<SigningKey> {
    let raw = B64.decode(b64)?;
    let bytes: [u8; 32] = raw
        .try_into()
        .map_err(|_| anyhow::anyhow!("Invalid P-256 key length"))?;
    Ok(SigningKey::from_bytes((&bytes).into())?)
}

fn proof_key_jwk(key: &SigningKey) -> serde_json::Value {
    let point = key.verifying_key().to_encoded_point(false);
    let x = B64.encode(point.x().expect("uncompressed point has x"));
    let y = B64.encode(point.y().expect("uncompressed point has y"));
    json!({
        "alg": "ES256",
        "crv": "P-256",
        "kty": "EC",
        "use": "sig",
        "x": x,
        "y": y,
    })
}

/// Sign an Xbox Live HTTP request per the Windows DeviceAuth wire format:
/// `Signature = base64(ver(4) || filetime(8) || raw_ecdsa_p256_r||s(64))`
pub(crate) fn sign_xbox_request(
    key: &SigningKey,
    method: &str,
    path: &str,
    body: &[u8],
) -> String {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let filetime = ((now_secs + FILETIME_UNIX_DIFF_SECS) as u64).saturating_mul(10_000_000);
    sign_xbox_request_at(key, method, path, body, filetime)
}

fn sign_xbox_request_at(
    key: &SigningKey,
    method: &str,
    path: &str,
    body: &[u8],
    filetime: u64,
) -> String {
    let ver = 1u32.to_be_bytes();
    let ts = filetime.to_be_bytes();
    let mut input = Vec::with_capacity(ver.len() + ts.len() + method.len() + path.len() + body.len() + 6);
    input.extend_from_slice(&ver);
    input.push(0);
    input.extend_from_slice(&ts);
    input.push(0);
    input.extend_from_slice(method.as_bytes());
    input.push(0);
    input.extend_from_slice(path.as_bytes());
    input.push(0);
    input.push(0); // empty Authorization header
    input.extend_from_slice(body);
    input.push(0);

    let sig: Signature = key.sign(&input);
    let mut out = Vec::with_capacity(76);
    out.extend_from_slice(&ver);
    out.extend_from_slice(&ts);
    out.extend_from_slice(&sig.to_bytes());
    B64.encode(out)
}

fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    out
}

fn is_fresh(iso: &str, margin_secs: i64) -> bool {
    let Ok(dt) = DateTime::parse_from_rfc3339(iso) else {
        return false;
    };
    (dt.with_timezone(&Utc) - Utc::now()).num_seconds() > margin_secs
}

fn fmt_remaining(label: &str, iso: Option<&str>) -> String {
    let Some(s) = iso else {
        return format!("{label}: unknown");
    };
    match DateTime::parse_from_rfc3339(s) {
        Ok(dt) => {
            let secs = (dt.with_timezone(&Utc) - Utc::now()).num_seconds();
            if secs <= 0 {
                format!("{label}: EXPIRED ({s})")
            } else {
                format!("{label}: {:.1}h left", secs as f64 / 3600.0)
            }
        }
        Err(_) => format!("{label}: {s}"),
    }
}

fn check_iso_expiry(label: &str, iso: Option<&str>) -> Result<()> {
    let Some(s) = iso else { return Ok(()) };
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        if dt.with_timezone(&Utc) <= Utc::now() {
            bail!("{label} token expired at {s}");
        }
    }
    Ok(())
}

// --- Optional explicit preauth-file override (decoupled from any default path) ---

#[derive(Deserialize)]
struct ExternalPreauthFile {
    realms_token: Option<String>,
    realms_uhs: Option<String>,
    realms_expiry: Option<String>,
    sisu_token: Option<String>,
    sisu_uhs: Option<String>,
    sisu_expiry: Option<String>,
}

pub fn load_external_preauth(path: &Path) -> Result<AuthTokens> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read preauth file: {}", path.display()))?;
    let parsed: ExternalPreauthFile = serde_json::from_str(&raw)
        .with_context(|| format!("Invalid JSON in preauth file: {}", path.display()))?;
    let tokens = AuthTokens {
        realms_uhs: parsed
            .realms_uhs
            .filter(|s| !s.is_empty())
            .context("Missing realms_uhs in preauth file")?,
        realms_token: parsed
            .realms_token
            .filter(|s| !s.is_empty())
            .context("Missing realms_token in preauth file")?,
        realms_expiry: parsed.realms_expiry,
        sisu_uhs: parsed
            .sisu_uhs
            .filter(|s| !s.is_empty())
            .context("Missing sisu_uhs in preauth file")?,
        sisu_token: parsed
            .sisu_token
            .filter(|s| !s.is_empty())
            .context("Missing sisu_token in preauth file")?,
        sisu_expiry: parsed.sisu_expiry,
        gamertag: None,
    };
    tokens.check_expiry()?;
    Ok(tokens)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xbox_signature_is_76_bytes_base64() {
        let key = SigningKey::random(&mut OsRng);
        let b64 = sign_xbox_request_at(&key, "POST", "/xsts/authorize", b"{}", 133_000_000_000_000_000);
        let raw = B64.decode(b64).unwrap();
        assert_eq!(raw.len(), 76);
        assert_eq!(&raw[0..4], &1u32.to_be_bytes());
    }

    #[test]
    fn qr_renders_unicode_blocks() {
        let qr = render_qr("https://www.microsoft.com/link").unwrap();
        assert!(!qr.is_empty());
        assert!(qr.lines().count() > 10);
    }

    #[test]
    fn url_encode_handles_msa_scope() {
        assert_eq!(
            url_encode("service::user.auth.xboxlive.com::MBI_SSL"),
            "service%3A%3Auser.auth.xboxlive.com%3A%3AMBI_SSL"
        );
    }
}
