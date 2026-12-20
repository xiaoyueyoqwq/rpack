pub mod auth;
pub mod cache;
pub mod download;
pub mod install;
pub mod playfab;
pub mod realms;

pub use reqwest::Client as HttpClient;

/// Mandatory User-Agent for Xbox XForge asset CDNs (`xforgeassets001/002.xboxlive.com`).
/// Other UAs receive a deceptive 9-byte HTTP 404 Not Found.
pub const XBOX_USER_AGENT: &str = "libHttpClient/1.0.0.0";
pub const DEFAULT_CLIENT_VERSION: &str = "1.26.71";

/// Format a byte count for human-readable terminal output.
pub fn format_bytes(bytes: u64) -> String {
    const MIB: f64 = 1024.0 * 1024.0;
    const KIB: f64 = 1024.0;
    let b = bytes as f64;
    if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Format a throughput rate in bytes/sec.
pub fn format_rate(bytes_per_sec: f64) -> String {
    format!("{}/s", format_bytes(bytes_per_sec.max(0.0) as u64))
}

/// Parse Bedrock versions from JSON arrays (`[1, 0, 15]`), bracketed strings (`"[4,1,4]"`),
/// or dotted strings (`"1.0.11"`).
pub fn parse_version_str(raw: &str) -> Vec<u32> {
    let cleaned = raw.trim().trim_matches(|c| matches!(c, '[' | ']' | '(' | ')'));
    let sep = if cleaned.contains(',') { ',' } else { '.' };
    cleaned
        .split(sep)
        .filter_map(|p| {
            let t = p.trim();
            if t.is_empty() {
                None
            } else {
                t.parse::<u32>().ok()
            }
        })
        .collect()
}

pub fn parse_version_value(val: &serde_json::Value) -> Vec<u32> {
    match val {
        serde_json::Value::Array(arr) => arr
            .iter()
            .filter_map(|v| v.as_u64().map(|n| n as u32))
            .collect(),
        serde_json::Value::String(s) => parse_version_str(s),
        _ => Vec::new(),
    }
}

pub fn format_version(ver: &[u32]) -> String {
    ver.iter()
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

/// Build an API HTTP client with the Xbox `libHttpClient` UA and optional proxy bypass.
pub fn build_api_client(use_proxy: bool, interface: Option<&str>) -> anyhow::Result<reqwest::Client> {
    let mut b = reqwest::Client::builder()
        .user_agent(XBOX_USER_AGENT)
        .connect_timeout(std::time::Duration::from_secs(10))
        .timeout(std::time::Duration::from_secs(25));
    if !use_proxy {
        b = b.no_proxy();
    }
    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    if let Some(iface) = interface {
        b = b.interface(iface);
    }
    #[cfg(not(any(target_os = "android", target_os = "fuchsia", target_os = "linux")))]
    let _ = interface;
    Ok(b.build()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_bedrock_version_formats() {
        assert_eq!(parse_version_str("1.0.11"), vec![1, 0, 11]);
        assert_eq!(parse_version_str("[4,1,4]"), vec![4, 1, 4]);
        assert_eq!(parse_version_str("[1, 2, 5]"), vec![1, 2, 5]);
        assert_eq!(
            parse_version_value(&serde_json::json!([1, 0, 15])),
            vec![1, 0, 15]
        );
        assert_eq!(
            parse_version_value(&serde_json::json!("[1,1,9]")),
            vec![1, 1, 9]
        );
        assert_eq!(format_version(&[1, 0, 15]), "1.0.15");
    }
}
