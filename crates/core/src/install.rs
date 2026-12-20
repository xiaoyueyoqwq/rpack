use crate::cache::InstallPlanItem;
use crate::realms::PackKind;
use crate::{format_version, parse_version_value};
use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use zip::ZipArchive;

#[derive(Deserialize)]
struct InnerManifest {
    header: Option<InnerHeader>,
    #[serde(default)]
    modules: Vec<InnerModule>,
}

#[derive(Deserialize)]
struct InnerHeader {
    uuid: Option<String>,
    version: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct InnerModule {
    #[serde(rename = "type")]
    module_type: Option<String>,
}

/// Generate a deterministic 12-char base64url folder name matching Bedrock's cache layout.
/// Minecraft indexes `premium_cache` strictly by `<uuid>_<version>` from `manifest.json`.
pub fn generate_folder_name(uuid: &str, version_str: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(format!("{uuid}_{version_str}").as_bytes());
    let digest = hasher.finalize();
    URL_SAFE.encode(&digest[..8])
}

/// Unpack a downloaded Marketplace bundle ZIP (`ppack0.zip`, `ppack1.zip`, ...) or single-pack ZIP
/// into `<target_cache_root>/{resource_packs,behavior_packs}/<folder>`.
/// When `backup_dir` is `Some`, replaced directories are moved there before atomic rename.
pub fn install_bundle_zip(
    bundle_path: &Path,
    plan_by_uuid: &HashMap<String, InstallPlanItem>,
    target_cache_root: &Path,
    backup_dir: Option<&Path>,
) -> Result<usize> {
    let outer_file = File::open(bundle_path)
        .with_context(|| format!("Failed to open bundle ZIP: {}", bundle_path.display()))?;
    let mut outer = ZipArchive::new(outer_file)
        .with_context(|| format!("Invalid ZIP archive: {}", bundle_path.display()))?;

    let inner_zip_names: Vec<String> = (0..outer.len())
        .filter_map(|i| {
            let f = outer.by_index(i).ok()?;
            let name = f.name().to_string();
            if name.to_ascii_lowercase().ends_with(".zip") {
                Some(name)
            } else {
                None
            }
        })
        .collect();

    let mut installed = 0usize;
    if inner_zip_names.is_empty() {
        installed += install_single_pack_zip(bundle_path, "bundle", plan_by_uuid, target_cache_root, backup_dir)?;
    } else {
        for inner_name in inner_zip_names {
            let mut tmp = tempfile::Builder::new().suffix(".zip").tempfile()?;
            {
                let mut entry = outer.by_name(&inner_name)?;
                std::io::copy(&mut entry, tmp.as_file_mut())?;
            }
            installed += install_single_pack_zip(tmp.path(), &inner_name, plan_by_uuid, target_cache_root, backup_dir)?;
        }
    }

    Ok(installed)
}

fn install_single_pack_zip(
    zip_path: &Path,
    label: &str,
    plan_by_uuid: &HashMap<String, InstallPlanItem>,
    target_cache_root: &Path,
    backup_dir: Option<&Path>,
) -> Result<usize> {
    let file = File::open(zip_path)?;
    let mut archive = ZipArchive::new(file)
        .with_context(|| format!("Invalid inner ZIP {label}"))?;

    let manifest_raw = {
        let mut mf = match archive.by_name("manifest.json") {
            Ok(f) => f,
            Err(_) => return Ok(0),
        };
        let mut s = String::new();
        mf.read_to_string(&mut s)?;
        s
    };

    let manifest: InnerManifest =
        serde_json::from_str(&manifest_raw).with_context(|| format!("Invalid manifest.json in {label}"))?;
    let Some(hdr) = manifest.header else {
        return Ok(0);
    };
    let Some(uid) = hdr.uuid.map(|s| s.to_ascii_lowercase()) else {
        return Ok(0);
    };
    let Some(item) = plan_by_uuid.get(&uid) else {
        return Ok(0);
    };

    let ver = hdr
        .version
        .as_ref()
        .map(parse_version_value)
        .unwrap_or_default();
    if ver != item.version {
        eprintln!(
            "  [warn] {label} version mismatch for {} ({uid}): got {}, realm wants {}",
            item.name,
            format_version(&ver),
            format_version(&item.version)
        );
    }

    let kind = match manifest
        .modules
        .first()
        .and_then(|m| m.module_type.as_deref())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("data") => PackKind::Behavior,
        Some("resources") => PackKind::Resource,
        _ => item.kind,
    };

    let parent_dir = target_cache_root.join(kind.dir_name());
    std::fs::create_dir_all(&parent_dir)?;

    let reuse = item
        .old_dirs
        .iter()
        .find(|p| p.parent().and_then(|x| x.file_name()).and_then(|x| x.to_str()) == Some(kind.dir_name()));
    let folder_name = match reuse.and_then(|p| p.file_name()).and_then(|x| x.to_str()) {
        Some(existing) => existing.to_string(),
        None => generate_folder_name(&uid, &format_version(&ver)),
    };
    let final_dir = parent_dir.join(&folder_name);

    let staging = tempfile::Builder::new()
        .prefix(".tmp_rpack_")
        .tempdir_in(&parent_dir)?;
    safe_extract_archive(&mut archive, staging.path())?;

    if final_dir.exists() {
        move_or_remove(&final_dir, kind.dir_name(), backup_dir)?;
    }
    for old in &item.old_dirs {
        if old.exists() && old != &final_dir {
            let old_kind = old
                .parent()
                .and_then(|x| x.file_name())
                .and_then(|x| x.to_str())
                .unwrap_or(kind.dir_name());
            move_or_remove(old, old_kind, backup_dir)?;
        }
    }

    let staging_path = staging.keep();
    std::fs::rename(&staging_path, &final_dir).with_context(|| {
        format!(
            "Failed to move {} into {}",
            staging_path.display(),
            final_dir.display()
        )
    })?;
    println!(
        "  [install] {} {} -> {}/{}",
        item.name,
        format_version(&ver),
        kind.dir_name(),
        folder_name
    );
    Ok(1)
}

fn move_or_remove(src: &Path, kind_dir: &str, backup_dir: Option<&Path>) -> Result<()> {
    if let Some(broot) = backup_dir {
        let name = src
            .file_name()
            .context("Cache directory missing folder name")?;
        let dest_parent = broot.join(kind_dir);
        std::fs::create_dir_all(&dest_parent)?;
        let dest = dest_parent.join(name);
        if dest.exists() {
            std::fs::remove_dir_all(&dest)?;
        }
        // Try rename first (fast same-fs), fall back to copy+remove across mountpoints.
        if std::fs::rename(src, &dest).is_err() {
            copy_dir_recursive(src, &dest)?;
            std::fs::remove_dir_all(src)?;
        }
        println!("  [backup] {kind_dir}/{} -> {}", name.to_string_lossy(), dest.display());
    } else {
        std::fs::remove_dir_all(src)?;
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let out = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &out)?;
        } else {
            std::fs::copy(entry.path(), out)?;
        }
    }
    Ok(())
}

fn safe_extract_archive<R: Read + std::io::Seek>(
    archive: &mut ZipArchive<R>,
    dest_dir: &Path,
) -> Result<()> {
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let Some(rel) = safe_rel_path(entry.name()) else {
            bail!("Unsafe zip entry path blocked: {:?}", entry.name());
        };
        let target = dest_dir.join(rel);
        if entry.is_dir() {
            std::fs::create_dir_all(&target)?;
        } else {
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let mut out = File::create(&target)?;
            std::io::copy(&mut entry, &mut out)?;
        }
    }
    Ok(())
}

fn safe_rel_path(raw: &str) -> Option<PathBuf> {
    if raw.starts_with('/') || raw.starts_with('\\') {
        return None;
    }
    let normalized = raw.replace('\\', "/");
    let mut out = PathBuf::new();
    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(p) => out.push(p),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_zip_traversal_paths() {
        assert!(safe_rel_path("../evil.txt").is_none());
        assert!(safe_rel_path("/etc/passwd").is_none());
        assert!(safe_rel_path("a/../../b").is_none());
        assert_eq!(safe_rel_path("textures/block.png"), Some(PathBuf::from("textures/block.png")));
    }

    #[test]
    fn folder_name_is_12_char_base64url() {
        let name = generate_folder_name("1c9c8504-4985-44c8-a019-ad77dd893338", "1.0.11");
        assert_eq!(name.len(), 12);
        assert!(name.ends_with('='));
    }
}
