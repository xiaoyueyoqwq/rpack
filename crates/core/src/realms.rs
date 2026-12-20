use crate::auth::AuthTokens;
use crate::{format_version, parse_version_value};
use anyhow::{Context, Result, bail};
use reqwest::header::{ACCEPT, AUTHORIZATION, CACHE_CONTROL};
use serde::Deserialize;
use std::collections::HashMap;

pub const REALMS_BASE: &str = "https://bedrock.frontendlegacy.realms.minecraft-services.net";

#[derive(Clone, Debug)]
pub struct RealmSummary {
    pub id: u64,
    pub name: String,
    pub state: String,
    pub active_slot: Option<u32>,
    pub expired: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PackKind {
    Resource,
    Behavior,
}

impl PackKind {
    pub fn dir_name(self) -> &'static str {
        match self {
            PackKind::Resource => "resource_packs",
            PackKind::Behavior => "behavior_packs",
        }
    }

    pub fn short(self) -> &'static str {
        match self {
            PackKind::Resource => "RP",
            PackKind::Behavior => "BP",
        }
    }
}

#[derive(Clone, Debug)]
pub struct RealmPackEntry {
    pub uuid: String,
    pub version: Vec<u32>,
    pub kind: PackKind,
    pub name: String,
    pub is_marketplace: bool,
}

impl RealmPackEntry {
    pub fn version_string(&self) -> String {
        format_version(&self.version)
    }
}

#[derive(Clone, Debug)]
pub struct RealmContent {
    pub world_id: u64,
    pub name: String,
    pub packs: Vec<RealmPackEntry>,
}

#[derive(Deserialize)]
struct WorldsResponse {
    #[serde(default)]
    servers: Vec<WorldDto>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WorldDto {
    id: u64,
    name: Option<String>,
    state: Option<String>,
    active_slot: Option<u32>,
    #[serde(default)]
    expired: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WorldContentDto {
    world_id: Option<u64>,
    name: Option<String>,
    #[serde(default)]
    resource_packs: Vec<ContentPackDto>,
    #[serde(default)]
    behavior_packs: Vec<ContentPackDto>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ContentPackDto {
    pack_id: Option<String>,
    version: Option<serde_json::Value>,
    #[serde(default)]
    is_marketplace_pack: bool,
    localizations: Option<serde_json::Value>,
}

pub async fn list_realms(
    client: &reqwest::Client,
    tokens: &AuthTokens,
    client_version: &str,
) -> Result<Vec<RealmSummary>> {
    let url = format!("{REALMS_BASE}/worlds");
    let resp = client
        .get(&url)
        .header(AUTHORIZATION, tokens.realms_auth_header())
        .header("Client-Version", client_version)
        .header(ACCEPT, "application/json")
        .header(CACHE_CONTROL, "no-cache")
        .send()
        .await
        .context("GET /worlds request failed")?;
    let status = resp.status();
    let body = resp.bytes().await.context("Reading /worlds response failed")?;
    if !status.is_success() {
        let snippet = String::from_utf8_lossy(&body);
        bail!("GET /worlds failed: HTTP {status} {}", &snippet[..snippet.len().min(300)]);
    }
    let parsed: WorldsResponse =
        serde_json::from_slice(&body).context("Parsing /worlds JSON failed")?;
    Ok(parsed
        .servers
        .into_iter()
        .map(|s| RealmSummary {
            id: s.id,
            name: s.name.unwrap_or_default(),
            state: s.state.unwrap_or_else(|| "UNKNOWN".into()),
            active_slot: s.active_slot,
            expired: s.expired,
        })
        .collect())
}

pub async fn fetch_realm_content(
    client: &reqwest::Client,
    tokens: &AuthTokens,
    realm_id: u64,
    client_version: &str,
) -> Result<RealmContent> {
    let url = format!("{REALMS_BASE}/world/{realm_id}/content");
    let resp = client
        .get(&url)
        .header(AUTHORIZATION, tokens.realms_auth_header())
        .header("Client-Version", client_version)
        .header(ACCEPT, "application/json")
        .header(CACHE_CONTROL, "no-cache")
        .send()
        .await
        .with_context(|| format!("GET /world/{realm_id}/content request failed"))?;
    let status = resp.status();
    let body = resp
        .bytes()
        .await
        .context("Reading /world/{id}/content response failed")?;
    if !status.is_success() {
        let snippet = String::from_utf8_lossy(&body);
        bail!(
            "GET /world/{realm_id}/content failed: HTTP {status} {}",
            &snippet[..snippet.len().min(300)]
        );
    }
    let dto: WorldContentDto =
        serde_json::from_slice(&body).context("Parsing /world/{id}/content JSON failed")?;

    let mut packs = Vec::new();
    for (kind, list) in [
        (PackKind::Resource, dto.resource_packs),
        (PackKind::Behavior, dto.behavior_packs),
    ] {
        for p in list {
            let Some(uid) = p.pack_id.map(|s| s.to_ascii_lowercase()) else {
                continue;
            };
            let ver = p
                .version
                .as_ref()
                .map(parse_version_value)
                .unwrap_or_default();
            if uid.is_empty() || ver.is_empty() {
                continue;
            }
            let name = pick_localized_name(p.localizations.as_ref()).unwrap_or_else(|| uid.clone());
            packs.push(RealmPackEntry {
                uuid: uid,
                version: ver,
                kind,
                name,
                is_marketplace: p.is_marketplace_pack,
            });
        }
    }

    Ok(RealmContent {
        world_id: dto.world_id.unwrap_or(realm_id),
        name: dto.name.unwrap_or_default(),
        packs,
    })
}

fn pick_localized_name(locs: Option<&serde_json::Value>) -> Option<String> {
    let val = locs?;
    if let Some(map) = val.as_object() {
        // Realms `/world/{id}/content` wraps names inside `localeToPackText`.
        let text_map = map
            .get("localeToPackText")
            .and_then(|v| v.as_object())
            .unwrap_or(map);
        let default_loc = map.get("defaultLocale").and_then(|v| v.as_str());
        let typed: HashMap<&str, &serde_json::Value> =
            text_map.iter().map(|(k, v)| (k.as_str(), v)).collect();

        for key in ["en_US", "en-US", "zh_CN", "zh-CN"] {
            if let Some(entry) = typed.get(key) {
                if let Some(name) = extract_name(entry) {
                    return Some(clean_pack_name(&name));
                }
            }
        }
        if let Some(def) = default_loc {
            if let Some(entry) = typed.get(def) {
                if let Some(name) = extract_name(entry) {
                    return Some(clean_pack_name(&name));
                }
            }
        }
        for entry in text_map.values() {
            if let Some(name) = extract_name(entry) {
                return Some(clean_pack_name(&name));
            }
        }
    }
    None
}

fn clean_pack_name(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('#').trim();
    let mut out = String::with_capacity(trimmed.len());
    let mut chars = trimmed.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '§' {
            // Skip valid Minecraft formatting codes only (0-9, a-f, k-o, r, s, u).
            if let Some(&next) = chars.peek() {
                if matches!(
                    next.to_ascii_lowercase(),
                    '0'..='9' | 'a'..='f' | 'g' | 'k'..='o' | 'p' | 'q' | 'r' | 's' | 't' | 'u' | 'v'
                ) {
                    chars.next();
                    continue;
                }
            }
            continue;
        }
        out.push(c);
    }
    out.replace("&#39;", "'").trim().to_string()
}

fn extract_name(v: &serde_json::Value) -> Option<String> {
    v.get("name")
        .or_else(|| v.get("filteredName"))
        .or_else(|| v.get("Name"))
        .or_else(|| v.get("title"))
        .and_then(|n| n.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}
