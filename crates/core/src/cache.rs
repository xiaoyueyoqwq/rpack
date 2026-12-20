use crate::parse_version_value;
use crate::realms::{PackKind, RealmPackEntry};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct LocalPack {
    pub uuid: String,
    pub version: Vec<u32>,
    pub kind: PackKind,
    pub path: PathBuf,
}

#[derive(Clone, Debug)]
pub struct InstallPlanItem {
    pub uuid: String,
    pub version: Vec<u32>,
    pub kind: PackKind,
    pub name: String,
    pub old_dirs: Vec<PathBuf>,
}

#[derive(Deserialize)]
struct ManifestDto {
    header: Option<ManifestHeaderDto>,
}

#[derive(Deserialize)]
struct ManifestHeaderDto {
    uuid: Option<String>,
    version: Option<serde_json::Value>,
}

/// Auto-detect Minecraft Bedrock data directories on desktop platforms.
pub fn detect_game_dirs() -> Vec<PathBuf> {
    let mut candidates = Vec::new();

    #[cfg(target_os = "windows")]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            candidates.push(PathBuf::from(appdata).join("Minecraft Bedrock"));
        }
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            candidates.push(
                PathBuf::from(local)
                    .join("Packages")
                    .join("Microsoft.MinecraftUWP_8wekyb3d8bbwe")
                    .join("LocalState")
                    .join("games")
                    .join("com.mojang"),
            );
        }
    }

    #[cfg(target_os = "linux")]
    {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let xdg = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| home.as_ref().map(|h| h.join(".local/share")));

        if let Some(xdg) = xdg {
            candidates.push(
                xdg.join(
                    "bedrock-on-linux/compatdata/pfx/drive_c/users/steamuser/AppData/Roaming/Minecraft Bedrock",
                ),
            );
            let profiles = xdg.join("bedrock-on-linux/profiles");
            if let Ok(entries) = std::fs::read_dir(profiles) {
                let mut dirs: Vec<PathBuf> = entries
                    .filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|p| p.is_dir())
                    .collect();
                dirs.sort();
                for prof in dirs {
                    candidates.push(prof.join(
                        "compatdata/pfx/drive_c/users/steamuser/AppData/Roaming/Minecraft Bedrock",
                    ));
                }
            }
            candidates.push(xdg.join("mcpelauncher/games/com.mojang"));
        }
        if let Some(home) = home {
            candidates.push(
                home.join(".var/app/io.mrarm.mcpelauncher/data/mcpelauncher/games/com.mojang"),
            );
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            candidates.push(home.join("Library/Application Support/mcpelauncher/games/com.mojang"));
        }
    }

    candidates.into_iter().filter(|p| p.exists()).collect()
}

/// Scan `<game_dir>/premium_cache/{resource_packs,behavior_packs}/*/manifest.json`.
pub fn scan_premium_cache(game_dir: &Path) -> HashMap<String, Vec<LocalPack>> {
    let root = game_dir.join("premium_cache");
    let mut index: HashMap<String, Vec<LocalPack>> = HashMap::new();

    for kind in [PackKind::Resource, PackKind::Behavior] {
        let dir = root.join(kind.dir_name());
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let manifest_path = path.join("manifest.json");
            let Ok(raw) = std::fs::read_to_string(&manifest_path) else {
                continue;
            };
            let Ok(parsed) = serde_json::from_str::<ManifestDto>(&raw) else {
                continue;
            };
            let Some(hdr) = parsed.header else {
                continue;
            };
            let Some(uid) = hdr.uuid.map(|s| s.to_ascii_lowercase()) else {
                continue;
            };
            let ver = hdr
                .version
                .as_ref()
                .map(parse_version_value)
                .unwrap_or_default();
            if uid.is_empty() || ver.is_empty() {
                continue;
            }
            index.entry(uid.clone()).or_default().push(LocalPack {
                uuid: uid,
                version: ver,
                kind,
                path,
            });
        }
    }

    index
}

#[derive(Clone, Debug)]
pub enum DiffStatus {
    UpToDate,
    Missing,
    Outdated { local_versions: Vec<Vec<u32>> },
    Forced,
}

#[derive(Clone, Debug)]
pub struct DiffEntry {
    pub pack: RealmPackEntry,
    pub status: DiffStatus,
    pub local_dirs: Vec<PathBuf>,
}

pub fn diff_marketplace_packs(
    marketplace_packs: &[RealmPackEntry],
    local_index: &HashMap<String, Vec<LocalPack>>,
    force_all: bool,
    force_uuids: &[String],
) -> Vec<DiffEntry> {
    let forced_set: std::collections::HashSet<String> =
        force_uuids.iter().map(|s| s.to_ascii_lowercase()).collect();

    marketplace_packs
        .iter()
        .map(|p| {
            let locals = local_index.get(&p.uuid).cloned().unwrap_or_default();
            let exact = locals.iter().any(|lp| lp.version == p.version);
            let forced = force_all || forced_set.contains(&p.uuid);
            let status = if exact && !forced {
                DiffStatus::UpToDate
            } else if exact && forced {
                DiffStatus::Forced
            } else if !locals.is_empty() {
                DiffStatus::Outdated {
                    local_versions: locals.iter().map(|lp| lp.version.clone()).collect(),
                }
            } else {
                DiffStatus::Missing
            };
            DiffEntry {
                pack: p.clone(),
                status,
                local_dirs: locals.into_iter().map(|lp| lp.path).collect(),
            }
        })
        .collect()
}

/// Best-effort check whether Minecraft is currently running before writing live cache.
pub fn minecraft_running() -> bool {
    #[cfg(target_os = "linux")]
    {
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return false;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            if !name.to_string_lossy().chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            if let Ok(cmd) = std::fs::read(entry.path().join("cmdline")) {
                if cmd.windows(21).any(|w| w == b"Minecraft.Windows.exe") {
                    return true;
                }
            }
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}
