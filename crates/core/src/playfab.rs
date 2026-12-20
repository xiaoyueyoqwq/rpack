use crate::auth::AuthTokens;
use crate::{format_version, parse_version_str};
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::json;
use std::collections::{HashMap, HashSet};

pub const PLAYFAB_TITLE_ID: &str = "20CA2";
pub const PLAYFAB_BASE: &str = "https://20ca2.playfabapi.com";

#[derive(Clone, Debug)]
pub struct ResolvedOffer {
    pub offer_id: String,
    pub title: String,
    pub pack_uuids: HashSet<String>,
    pub content_url: String,
    pub content_tags: Vec<String>,
    pub min_client_version: Vec<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PfResponse<T> {
    data: Option<T>,
    error: Option<String>,
    error_message: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct LoginData {
    play_fab_id: Option<String>,
    entity_token: Option<EntityTokenWrap>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct EntityTokenWrap {
    entity_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct CatalogItemsData {
    #[serde(default)]
    items: Vec<CatalogItemDto>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct CatalogItemDto {
    id: Option<String>,
    title: Option<HashMap<String, String>>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    contents: Vec<ContentDto>,
    display_properties: Option<DisplayPropertiesDto>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DisplayPropertiesDto {
    #[serde(default)]
    pack_identity: Vec<PackIdentityDto>,
}

#[derive(Deserialize)]
struct PackIdentityDto {
    uuid: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ContentDto {
    #[serde(rename = "Type")]
    content_type: Option<String>,
    url: Option<String>,
    min_client_version: Option<String>,
    max_client_version: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
}

/// Login with Xbox SISU token and upgrade to a `master_player_account` EntityToken.
/// That elevated token searches the full shared Marketplace namespace `B63A0803D3653643`,
/// working for both owned and unowned packs without hitting the entitlements API.
pub async fn obtain_master_entity_token(
    client: &reqwest::Client,
    tokens: &AuthTokens,
) -> Result<String> {
    let login_url = format!("{PLAYFAB_BASE}/Client/LoginWithXbox");
    let login_resp: PfResponse<LoginData> = post_json(
        client,
        &login_url,
        None,
        &json!({
            "CreateAccount": false,
            "TitleId": PLAYFAB_TITLE_ID,
            "XboxToken": tokens.playfab_xbox_token(),
        }),
    )
    .await
    .context("PlayFab LoginWithXbox failed")?;

    let login_data = login_resp
        .data
        .context("PlayFab LoginWithXbox returned no data")?;
    let pf_id = login_data
        .play_fab_id
        .context("PlayFab LoginWithXbox missing PlayFabId")?;
    let title_token = login_data
        .entity_token
        .and_then(|e| e.entity_token)
        .context("PlayFab LoginWithXbox missing EntityToken")?;

    let token_url = format!("{PLAYFAB_BASE}/Authentication/GetEntityToken");
    let master_resp: PfResponse<EntityTokenWrap> = post_json(
        client,
        &token_url,
        Some(&title_token),
        &json!({
            "Entity": {
                "Id": pf_id,
                "Type": "master_player_account",
            }
        }),
    )
    .await
    .context("PlayFab GetEntityToken(master_player_account) failed")?;

    master_resp
        .data
        .and_then(|d| d.entity_token)
        .context("Missing master_player_account EntityToken")
}

/// Resolve Marketplace pack UUIDs to bundle offers and optimal PlayFab/Akamai CDN URLs.
pub async fn resolve_offers(
    client: &reqwest::Client,
    master_token: &str,
    uuids: &[String],
    client_version: &str,
) -> Result<Vec<ResolvedOffer>> {
    if uuids.is_empty() {
        return Ok(Vec::new());
    }

    let search_url = format!("{PLAYFAB_BASE}/Catalog/Search");
    let mut offer_ids: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for chunk in uuids.chunks(8) {
        let filter = chunk
            .iter()
            .map(|u| format!("tags/any(t: t eq '{u}')"))
            .collect::<Vec<_>>()
            .join(" or ");
        let resp: PfResponse<CatalogItemsData> = post_json(
            client,
            &search_url,
            Some(master_token),
            &json!({
                "Filter": filter,
                "Top": 50,
                "Count": true,
            }),
        )
        .await
        .context("PlayFab Catalog/Search failed")?;

        if let Some(data) = resp.data {
            for item in data.items {
                if let Some(id) = item.id {
                    if seen.insert(id.clone()) {
                        offer_ids.push(id);
                    }
                }
            }
        }
    }

    if offer_ids.is_empty() {
        return Ok(Vec::new());
    }

    let get_url = format!("{PLAYFAB_BASE}/Catalog/GetItems");
    let mut resolved = Vec::new();
    let client_ver = parse_version_str(client_version);
    let wanted_uuids: HashSet<String> = uuids.iter().map(|s| s.to_ascii_lowercase()).collect();

    // Batch GetItems in groups of 50.
    for chunk in offer_ids.chunks(50) {
        let resp: PfResponse<CatalogItemsData> = post_json(
            client,
            &get_url,
            Some(master_token),
            &json!({ "Ids": chunk }),
        )
        .await
        .context("PlayFab Catalog/GetItems failed")?;

        let items = resp.data.map(|d| d.items).unwrap_or_default();
        for item in items {
            let offer_id = match item.id {
                Some(id) => id,
                None => continue,
            };
            let title = item
                .title
                .as_ref()
                .and_then(|m| {
                    m.get("NEUTRAL")
                        .or_else(|| m.get("neutral"))
                        .or_else(|| m.get("en-US"))
                })
                .cloned()
                .unwrap_or_else(|| offer_id.clone());

            let Some(best) = pick_best_content(&item.contents, &client_ver) else {
                eprintln!(
                    "[warn] No compatible content binary for offer {offer_id} ({title}) at client {client_version}"
                );
                continue;
            };
            let content_url = match best.url.clone() {
                Some(u) if !u.is_empty() => u,
                _ => continue,
            };

            let mut matched: HashSet<String> = item
                .display_properties
                .as_ref()
                .map(|dp| {
                    dp.pack_identity
                        .iter()
                        .filter_map(|p| p.uuid.as_ref().map(|s| s.to_ascii_lowercase()))
                        .filter(|u| wanted_uuids.contains(u))
                        .collect()
                })
                .unwrap_or_default();
            if matched.is_empty() {
                matched = item
                    .tags
                    .iter()
                    .map(|t| t.to_ascii_lowercase())
                    .filter(|t| wanted_uuids.contains(t))
                    .collect();
            }

            let min_client_version = best
                .min_client_version
                .as_deref()
                .map(parse_version_str)
                .unwrap_or_default();

            resolved.push(ResolvedOffer {
                offer_id,
                title,
                pack_uuids: matched,
                content_url,
                content_tags: best.tags.clone(),
                min_client_version,
            });
        }
    }

    Ok(resolved)
}

fn pick_best_content<'a>(
    contents: &'a [ContentDto],
    client_ver: &[u32],
) -> Option<&'a ContentDto> {
    let mut best: Option<((u8, u8, Vec<u32>), &'a ContentDto)> = None;
    for c in contents {
        let Some(url) = c.url.as_deref() else {
            continue;
        };
        if url.is_empty() {
            continue;
        }
        let ctype = c
            .content_type
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();
        if ctype == "skinbinary" {
            continue;
        }
        let min_v = c
            .min_client_version
            .as_deref()
            .map(parse_version_str)
            .unwrap_or_else(|| vec![0, 0, 0]);
        let max_v = c
            .max_client_version
            .as_deref()
            .map(parse_version_str)
            .unwrap_or_else(|| vec![65535, 65535, 65535]);
        if compare_versions(client_ver, &min_v).is_lt()
            || compare_versions(client_ver, &max_v).is_gt()
        {
            continue;
        }
        let is_res = u8::from(ctype == "resourcebinary");
        let is_opt = u8::from(c.tags.iter().any(|t| t.starts_with("optimized-")));
        let key = (is_res, is_opt, min_v);
        let replace = match &best {
            None => true,
            Some((prev_key, _)) => key > *prev_key,
        };
        if replace {
            best = Some((key, c));
        }
    }
    best.map(|(_, c)| c)
}

fn compare_versions(a: &[u32], b: &[u32]) -> std::cmp::Ordering {
    let len = a.len().max(b.len());
    for i in 0..len {
        let av = *a.get(i).unwrap_or(&0);
        let bv = *b.get(i).unwrap_or(&0);
        match av.cmp(&bv) {
            std::cmp::Ordering::Equal => continue,
            ord => return ord,
        }
    }
    std::cmp::Ordering::Equal
}

async fn post_json<T: for<'de> Deserialize<'de>>(
    client: &reqwest::Client,
    url: &str,
    entity_token: Option<&str>,
    payload: &serde_json::Value,
) -> Result<PfResponse<T>> {
    let mut req = client
        .post(url)
        .header("Accept", "application/json")
        .header("Content-Type", "application/json")
        .body(serde_json::to_vec(payload)?);
    if let Some(tok) = entity_token {
        req = req.header("X-EntityToken", tok);
    }
    let resp = req.send().await?;
    let status = resp.status();
    let bytes = resp.bytes().await?;
    let parsed: PfResponse<T> = serde_json::from_slice(&bytes).with_context(|| {
        let snippet = String::from_utf8_lossy(&bytes);
        format!(
            "Invalid PlayFab JSON from {url} (HTTP {status}): {}",
            &snippet[..snippet.len().min(300)]
        )
    })?;
    if !status.is_success() || parsed.error.is_some() {
        bail!(
            "PlayFab error at {url}: HTTP {status} {:?} {}",
            parsed.error,
            parsed.error_message.unwrap_or_default()
        );
    }
    Ok(parsed)
}

pub fn summarize_offer(o: &ResolvedOffer) -> String {
    let host = url::Url::parse(&o.content_url)
        .ok()
        .and_then(|u| u.host_str().map(ToString::to_string))
        .unwrap_or_else(|| "unknown".into());
    let tags = if o.content_tags.is_empty() {
        "default".to_string()
    } else {
        o.content_tags.join(",")
    };
    format!(
        "{} (offer={}) host={host} min={} tags={tags}",
        o.title,
        o.offer_id,
        format_version(&o.min_client_version)
    )
}
