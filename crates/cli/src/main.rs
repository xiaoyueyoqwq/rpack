use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use realm_pack_core::auth::{
    AuthTokens, StoredSession, load_external_preauth, load_or_refresh_session, login_and_save,
};
use realm_pack_core::cache::{
    DiffEntry, DiffStatus, InstallPlanItem, detect_game_dirs, diff_marketplace_packs,
    minecraft_running, scan_premium_cache,
};
use realm_pack_core::download::{DownloadOptions, download_file};
use realm_pack_core::install::install_bundle_zip;
use realm_pack_core::playfab::{obtain_master_entity_token, resolve_offers, summarize_offer};
use realm_pack_core::realms::{fetch_realm_content, list_realms};
use realm_pack_core::{
    DEFAULT_CLIENT_VERSION, HttpClient, build_api_client, format_bytes, format_rate, format_version,
};
use std::collections::HashMap;
use std::io::{self, Write};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "rpack",
    version,
    about = "Fast PC CLI to pre-download Minecraft Bedrock Realm Marketplace packs via PlayFab/Akamai CDNs"
)]
struct Cli {
    /// Override Minecraft Bedrock data directory containing premium_cache/.
    #[arg(long, global = true)]
    game_dir: Option<PathBuf>,

    /// Override standalone session file path (default: OS data dir / rpack / auth.json).
    #[arg(long, global = true)]
    session: Option<PathBuf>,

    /// Optional explicit preauth JSON file override (bypasses standalone session).
    #[arg(long, global = true)]
    preauth: Option<PathBuf>,

    /// Client-Version header sent to Realms API.
    #[arg(long, global = true, default_value = DEFAULT_CLIENT_VERSION)]
    client_version: String,

    /// Respect HTTP(S)_PROXY environment variables (default: direct).
    #[arg(long, global = true)]
    use_proxy: bool,

    /// Bind sockets to a specific network interface on Linux (e.g. wlp4s0 to bypass TUN).
    #[arg(long, global = true)]
    interface: Option<String>,

    #[command(subcommand)]
    cmd: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Sign in with Microsoft / Xbox via microsoft.com/link and terminal QR code.
    Login,

    /// Remove the saved local standalone session.
    Logout,

    /// Show current authentication status (refreshes silently if needed).
    Whoami,

    /// List accessible Realms for the current account.
    List,

    /// Compare a Realm's Marketplace packs against local premium_cache without downloading.
    Diff {
        /// Target Realm world ID (auto-selected when the account has only one Realm).
        #[arg(long)]
        realm_id: Option<u64>,
    },

    /// Resolve, download, and optionally install missing/outdated Marketplace packs.
    Sync {
        /// Target Realm world ID (auto-selected when the account has only one Realm).
        #[arg(long)]
        realm_id: Option<u64>,

        /// Concurrent Range download workers per bundle.
        #[arg(long, default_value_t = 8)]
        threads: usize,

        /// Benchmark candidate Akamai edge IPs before downloading each bundle.
        #[arg(long)]
        edge_probe: bool,

        /// Backup directory for replaced cache folders when using --apply.
        #[arg(long, default_value = "./backup")]
        backup_dir: PathBuf,

        /// Download and unpack into a staging directory instead of live premium_cache.
        #[arg(long)]
        stage_dir: Option<PathBuf>,

        /// Treat specified pack UUID(s) as missing.
        #[arg(long)]
        force_uuid: Vec<String>,

        /// Treat all Marketplace packs on the Realm as missing.
        #[arg(long)]
        force_all: bool,

        /// Actually write missing/outdated packs into premium_cache.
        #[arg(long)]
        apply: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let api = build_api_client(cli.use_proxy, cli.interface.as_deref())?;

    match &cli.cmd {
        None => {
            return run_interactive(&api, &cli).await;
        }
        Some(Command::Login) => {
            let path = session_path(&cli)?;
            let tokens = login_and_save(&api, &path).await?;
            println!("\n[auth] Signed in successfully ({})", tokens.remaining_summary());
            println!("[auth] Saved session to {}", path.display());
            return Ok(());
        }
        Some(Command::Logout) => {
            let path = session_path(&cli)?;
            if StoredSession::delete(&path)? {
                println!("[auth] Removed session {}", path.display());
            } else {
                println!("[auth] No saved session at {}", path.display());
            }
            return Ok(());
        }
        Some(Command::Whoami) => {
            let tokens = load_tokens(&api, &cli).await?;
            if let Some(ref p) = cli.preauth {
                println!("[auth] source={} ({})", p.display(), tokens.remaining_summary());
            } else {
                let p = session_path(&cli)?;
                println!("[auth] source={} ({})", p.display(), tokens.remaining_summary());
            }
            return Ok(());
        }
        _ => {}
    }

    let tokens = load_tokens(&api, &cli).await?;
    println!("[auth] {}", tokens.remaining_summary());

    match cli.cmd.expect("handled above") {
        Command::Login | Command::Logout | Command::Whoami => unreachable!(),
        Command::List => {
            let realms = list_realms(&api, &tokens, &cli.client_version).await?;
            if realms.is_empty() {
                println!("[realms] No accessible Realms found.");
                return Ok(());
            }
            println!("[realms] {} accessible Realm(s):", realms.len());
            for r in realms {
                println!(
                    "  - id={} name={:?} state={} active_slot={:?} expired={}",
                    r.id, r.name, r.state, r.active_slot, r.expired
                );
            }
        }
        Command::Diff { realm_id } => {
            let game_dir = resolve_game_dir(cli.game_dir)?;
            println!("[env] game_dir={}", game_dir.display());
            let target_id = resolve_realm_id(&api, &tokens, &cli.client_version, realm_id).await?;
            let content = fetch_realm_content(&api, &tokens, target_id, &cli.client_version).await?;
            let local_index = scan_premium_cache(&game_dir);
            let marketplace: Vec<_> = content.packs.iter().filter(|p| p.is_marketplace).cloned().collect();
            let custom: Vec<_> = content.packs.iter().filter(|p| !p.is_marketplace).cloned().collect();
            println!(
                "[realms] id={} name={:?} marketplace={} custom={}",
                content.world_id,
                content.name,
                marketplace.len(),
                custom.len()
            );
            print_custom(&custom);
            let diff = diff_marketplace_packs(&marketplace, &local_index, false, &[]);
            print_diff(&diff);
        }
        Command::Sync {
            realm_id,
            threads,
            edge_probe,
            backup_dir,
            stage_dir,
            force_uuid,
            force_all,
            apply,
        } => {
            if apply && stage_dir.is_some() {
                bail!("Use either --apply or --stage-dir, not both.");
            }
            if apply && minecraft_running() {
                bail!("Minecraft.Windows.exe appears to be running; close it before using --apply.");
            }

            let game_dir = resolve_game_dir(cli.game_dir)?;
            println!("[env] game_dir={}", game_dir.display());

            let target_id = resolve_realm_id(&api, &tokens, &cli.client_version, realm_id).await?;
            let content = fetch_realm_content(&api, &tokens, target_id, &cli.client_version).await?;
            let local_index = scan_premium_cache(&game_dir);
            let marketplace: Vec<_> = content.packs.iter().filter(|p| p.is_marketplace).cloned().collect();
            let custom: Vec<_> = content.packs.iter().filter(|p| !p.is_marketplace).cloned().collect();
            println!(
                "[realms] id={} name={:?} marketplace={} custom={}",
                content.world_id,
                content.name,
                marketplace.len(),
                custom.len()
            );
            print_custom(&custom);

            let diff = diff_marketplace_packs(&marketplace, &local_index, force_all, &force_uuid);
            print_diff(&diff);

            let mut needed: HashMap<String, InstallPlanItem> = HashMap::new();
            for entry in diff {
                if !matches!(entry.status, DiffStatus::UpToDate) {
                    needed.insert(
                        entry.pack.uuid.clone(),
                        InstallPlanItem {
                            uuid: entry.pack.uuid,
                            version: entry.pack.version,
                            kind: entry.pack.kind,
                            name: entry.pack.name,
                            old_dirs: entry.local_dirs,
                        },
                    );
                }
            }

            if needed.is_empty() {
                println!("\n[done] All Marketplace packs are already up to date in premium_cache.");
                return Ok(());
            }

            println!(
                "\n[playfab] Resolving {} pack UUID(s) via master_player_account...",
                needed.len()
            );
            let master = obtain_master_entity_token(&api, &tokens).await?;
            let mut uuids: Vec<String> = needed.keys().cloned().collect();
            uuids.sort();
            let offers = resolve_offers(&api, &master, &uuids, &cli.client_version).await?;
            println!("[playfab] Resolved {} bundle(s):", offers.len());
            for o in &offers {
                println!("  - {}", summarize_offer(o));
            }

            if !apply && stage_dir.is_none() {
                println!(
                    "\n[dry-run] Pass --stage-dir <path> to verify download/unpack, or --apply to install into premium_cache."
                );
                return Ok(());
            }

            let target_root = match &stage_dir {
                Some(s) => {
                    std::fs::create_dir_all(s)?;
                    println!(
                        "\n[stage] Downloading & unpacking into {} (live premium_cache untouched)",
                        s.display()
                    );
                    s.clone()
                }
                None => {
                    let root = game_dir.join("premium_cache");
                    println!("\n[apply] Downloading & installing into {}", root.display());
                    root
                }
            };
            let backup_ref = if stage_dir.is_some() {
                None
            } else {
                Some(backup_dir.as_path())
            };

            let dl_opts = DownloadOptions {
                max_threads: threads,
                edge_probe,
                use_proxy: cli.use_proxy,
                interface: cli.interface,
            };

            let tmp = tempfile::Builder::new().prefix("rpack_").tempdir()?;
            let mut total_bytes = 0u64;
            let mut total_time = Duration::ZERO;
            let mut installed = 0usize;

            for (i, offer) in offers.iter().enumerate() {
                println!("\n[{}/{}] {}", i + 1, offers.len(), offer.title);
                let bundle_path = tmp.path().join(format!("{}.zip", offer.offer_id));
                let stats = download_file(&offer.content_url, &bundle_path, &dl_opts).await?;
                let rate = stats.bytes as f64 / stats.elapsed.as_secs_f64().max(1e-4);
                println!(
                    "  [dl] {}t ({}) {} in {:.2}s ({}, splits={})",
                    stats.workers,
                    stats.endpoint,
                    format_bytes(stats.bytes),
                    stats.elapsed.as_secs_f64(),
                    format_rate(rate),
                    stats.splits
                );
                total_bytes += stats.bytes;
                total_time += stats.elapsed;

                let plan_slice: HashMap<String, InstallPlanItem> = needed
                    .iter()
                    .filter(|(u, _)| offer.pack_uuids.contains(*u))
                    .map(|(u, item)| {
                        let mut clone = item.clone();
                        if stage_dir.is_some() {
                            clone.old_dirs.clear();
                        }
                        (u.clone(), clone)
                    })
                    .collect();
                installed += install_bundle_zip(&bundle_path, &plan_slice, &target_root, backup_ref)?;
            }

            let avg = total_bytes as f64 / total_time.as_secs_f64().max(1e-4);
            println!(
                "\n[done] Installed {installed} pack folder(s), downloaded {} in {:.2}s ({} avg).",
                format_bytes(total_bytes),
                total_time.as_secs_f64(),
                format_rate(avg)
            );
        }
    }

    Ok(())
}

async fn run_interactive(api: &HttpClient, cli: &Cli) -> Result<()> {
    println!("rpack v{} — Minecraft Bedrock Realm Marketplace Pack Sync", env!("CARGO_PKG_VERSION"));
    println!();

    // 1. Detect Minecraft Bedrock directory.
    let game_dir = resolve_game_dir(cli.game_dir.clone())?;
    println!("[env]  game_dir = {}", game_dir.display());
    if minecraft_running() {
        println!("[warn] Minecraft appears to be running. Close it before installing into premium_cache.");
    }

    // 2. Ensure authenticated (auto-triggers microsoft.com/link + QR login on first run).
    let tokens = if let Some(ref preauth) = cli.preauth {
        load_external_preauth(preauth)?
    } else {
        let path = session_path(cli)?;
        match load_or_refresh_session(api, &path).await {
            Ok(t) => t,
            Err(_) => {
                println!("[auth] No valid saved session found — starting sign-in...\n");
                let t = login_and_save(api, &path).await?;
                println!("\n[auth] Saved session to {}", path.display());
                t
            }
        }
    };
    println!("[auth] {}\n", tokens.remaining_summary());

    // 3. Fetch Realms and pick one.
    let realms = list_realms(api, &tokens, &cli.client_version).await?;
    let realm_id = match realms.as_slice() {
        [] => bail!("No accessible Realms returned for this account."),
        [only] => {
            println!("[realm] Selected {} (id={}, state={})", only.name, only.id, only.state);
            only.id
        }
        many => {
            println!("[realm] Choose a Realm:");
            for (i, r) in many.iter().enumerate() {
                println!("  [{}] {} (id={}, state={})", i + 1, r.name, r.id, r.state);
            }
            loop {
                let raw = prompt_line(&format!("Select [1-{}]: ", many.len()))?;
                if let Ok(idx) = raw.parse::<usize>() {
                    if (1..=many.len()).contains(&idx) {
                        break many[idx - 1].id;
                    }
                }
                println!("Please enter a number between 1 and {}.", many.len());
            }
        }
    };

    // 4. Fetch Realm pack list & diff local premium_cache.
    let content = fetch_realm_content(api, &tokens, realm_id, &cli.client_version).await?;
    let local_index = scan_premium_cache(&game_dir);
    let marketplace: Vec<_> = content.packs.iter().filter(|p| p.is_marketplace).cloned().collect();
    let custom: Vec<_> = content.packs.iter().filter(|p| !p.is_marketplace).cloned().collect();
    println!(
        "\n[scan] {} marketplace pack entry/entries, {} custom pack(s)",
        marketplace.len(),
        custom.len()
    );
    print_custom(&custom);
    let diff = diff_marketplace_packs(&marketplace, &local_index, false, &[]);
    print_diff(&diff);

    let mut needed: HashMap<String, InstallPlanItem> = HashMap::new();
    for entry in diff {
        if !matches!(entry.status, DiffStatus::UpToDate) {
            needed.insert(
                entry.pack.uuid.clone(),
                InstallPlanItem {
                    uuid: entry.pack.uuid,
                    version: entry.pack.version,
                    kind: entry.pack.kind,
                    name: entry.pack.name,
                    old_dirs: entry.local_dirs,
                },
            );
        }
    }

    if needed.is_empty() {
        println!("\n[done] All Marketplace packs are already up to date in premium_cache!");
        return Ok(());
    }

    // 5. Resolve Marketplace bundle URLs.
    println!(
        "\n[playfab] Resolving {} missing/outdated pack(s)...",
        needed.len()
    );
    let master = obtain_master_entity_token(api, &tokens).await?;
    let mut uuids: Vec<String> = needed.keys().cloned().collect();
    uuids.sort();
    let offers = resolve_offers(api, &master, &uuids, &cli.client_version).await?;
    println!("[playfab] Ready to download {} bundle(s):", offers.len());
    for o in &offers {
        println!("  - {}", summarize_offer(o));
    }

    // 6. Confirm and install.
    let target_root = game_dir.join("premium_cache");
    let answer = prompt_line(&format!(
        "\nDownload and install into {}? [Y/n]: ",
        target_root.display()
    ))?;
    if !answer.is_empty() && !matches!(answer.to_ascii_lowercase().as_str(), "y" | "yes") {
        println!("[cancel] Aborted without modifying premium_cache.");
        return Ok(());
    }
    if minecraft_running() {
        bail!("Minecraft.Windows.exe appears to be running; close it and re-run rpack.");
    }

    let dl_opts = DownloadOptions {
        max_threads: 8,
        edge_probe: true,
        use_proxy: cli.use_proxy,
        interface: cli.interface.clone(),
    };
    let backup_dir = PathBuf::from("./backup");
    let tmp = tempfile::Builder::new().prefix("rpack_").tempdir()?;
    let mut total_bytes = 0u64;
    let mut total_time = Duration::ZERO;
    let mut installed = 0usize;

    for (i, offer) in offers.iter().enumerate() {
        println!("\n[{}/{}] {}", i + 1, offers.len(), offer.title);
        let bundle_path = tmp.path().join(format!("{}.zip", offer.offer_id));
        let stats = download_file(&offer.content_url, &bundle_path, &dl_opts).await?;
        let rate = stats.bytes as f64 / stats.elapsed.as_secs_f64().max(1e-4);
        println!(
            "  [dl] {}t ({}) {} in {:.2}s ({}, splits={})",
            stats.workers,
            stats.endpoint,
            format_bytes(stats.bytes),
            stats.elapsed.as_secs_f64(),
            format_rate(rate),
            stats.splits
        );
        total_bytes += stats.bytes;
        total_time += stats.elapsed;

        let plan_slice: HashMap<String, InstallPlanItem> = needed
            .iter()
            .filter(|(u, _)| offer.pack_uuids.contains(*u))
            .map(|(u, item)| (u.clone(), item.clone()))
            .collect();
        installed += install_bundle_zip(&bundle_path, &plan_slice, &target_root, Some(&backup_dir))?;
    }

    let avg = total_bytes as f64 / total_time.as_secs_f64().max(1e-4);
    println!(
        "\n[done] Installed {installed} pack folder(s), downloaded {} in {:.2}s ({} avg).",
        format_bytes(total_bytes),
        total_time.as_secs_f64(),
        format_rate(avg)
    );
    Ok(())
}

fn prompt_line(prompt: &str) -> Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut buf = String::new();
    io::stdin().read_line(&mut buf)?;
    Ok(buf.trim().to_string())
}

fn session_path(cli: &Cli) -> Result<PathBuf> {
    match &cli.session {
        Some(p) => Ok(p.clone()),
        None => StoredSession::default_path(),
    }
}

async fn load_tokens(api: &HttpClient, cli: &Cli) -> Result<AuthTokens> {
    if let Some(ref preauth) = cli.preauth {
        return load_external_preauth(preauth);
    }
    let path = session_path(cli)?;
    load_or_refresh_session(api, &path).await
}

fn resolve_game_dir(override_dir: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(d) = override_dir {
        return Ok(d);
    }
    let found = detect_game_dirs();
    found
        .into_iter()
        .next()
        .context("Could not auto-detect Minecraft Bedrock data directory; pass --game-dir")
}

async fn resolve_realm_id(
    api: &HttpClient,
    tokens: &AuthTokens,
    client_version: &str,
    explicit: Option<u64>,
) -> Result<u64> {
    if let Some(id) = explicit {
        return Ok(id);
    }
    let realms = list_realms(api, tokens, client_version).await?;
    match realms.as_slice() {
        [] => bail!("No accessible Realms returned for this account."),
        [only] => Ok(only.id),
        many => {
            println!("[realms] Multiple Realms found:");
            for r in many {
                println!("  - id={} name={:?} state={}", r.id, r.name, r.state);
            }
            bail!("Please specify --realm-id <id>.");
        }
    }
}

fn print_custom(custom: &[realm_pack_core::realms::RealmPackEntry]) {
    if custom.is_empty() {
        return;
    }
    println!("[diff] Custom packs (not on PlayFab Marketplace CDN, skipped):");
    for p in custom {
        println!(
            "  - [{}] {} ({} v{})",
            p.kind.short(),
            p.name,
            p.uuid,
            p.version_string()
        );
    }
}

fn print_diff(entries: &[DiffEntry]) {
    println!("[diff] Marketplace packs:");
    for e in entries {
        match &e.status {
            DiffStatus::UpToDate => println!(
                "  [OK]       {} {} v{}",
                e.pack.kind.short(),
                e.pack.name,
                e.pack.version_string()
            ),
            DiffStatus::Missing => println!(
                "  [MISSING]  {} {} need=v{} local=none",
                e.pack.kind.short(),
                e.pack.name,
                e.pack.version_string()
            ),
            DiffStatus::Outdated { local_versions } => {
                let locals = local_versions
                    .iter()
                    .map(|v| format_version(v))
                    .collect::<Vec<_>>()
                    .join(",");
                println!(
                    "  [OUTDATED] {} {} need=v{} local={locals}",
                    e.pack.kind.short(),
                    e.pack.name,
                    e.pack.version_string()
                );
            }
            DiffStatus::Forced => println!(
                "  [FORCED]   {} {} need=v{}",
                e.pack.kind.short(),
                e.pack.name,
                e.pack.version_string()
            ),
        }
    }
}
