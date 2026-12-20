# rpack

Fast PC CLI to pre-download Minecraft Bedrock Realm Marketplace packs directly from official PlayFab and Xbox Akamai CDNs into your local `premium_cache`.

In-game Bedrock Realm downloads route content packs over NetherNet WebRTC UDP, which on many networks stalls around `0.1 MB/s` or times out even with a system proxy enabled. `rpack` resolves the same Marketplace bundles over HTTPS, probes Akamai edge IPs, downloads them in parallel with work-stealing Range requests, and unpacks them into `premium_cache` so the game skips the slow in-game transfer.

## Features

- **Standalone Microsoft and Xbox Sign-In**: OAuth2 Device Code flow via `https://www.microsoft.com/link` with a compact terminal QR code and silent `refresh_token` renewal. No external launcher required.
- **No Entitlement Required for Resolution**: Upgrades the PlayFab session to `master_player_account` and resolves Marketplace pack UUIDs through batched `Catalog/Search` and `Catalog/GetItems` requests.
- **Multi-Threaded Work-Stealing Downloader**: `GET Range: bytes=0-0` probe with full-response stream reuse, aligned segment splitting by drain time, straggler eviction, positional disk writes, IPv6 preference, and Akamai edge-IP probing with strict TLS verification.
- **Xbox Asset CDN Support**: Sends `User-Agent: libHttpClient/1.0.0.0` so both `content*.prod.catalog.playfab.com` and `xforgeassets*.xboxlive.com` serve packages cleanly.
- **Safe Cache Installation**: Matches inner `ppack*.zip` archives by `manifest.json` UUID and version, blocks zip path traversal, writes atomically via a sibling staging directory, and backs up replaced folders.
- **Cross-Platform Desktop Auto-Detection**: Finds `Minecraft Bedrock` data directories across Windows GDK/UWP, Linux BedrockOnLinux and mcpelauncher, and macOS mcpelauncher.

## Installation

Download prebuilt archives from GitHub Releases for Linux `x86_64`, Windows `x86_64`, or macOS `arm64`, or build from source:

```bash
cargo test --workspace --locked
cargo build --release --bin rpack --locked
```

## Usage

Launch `rpack` with no subcommand for the guided interactive flow:

```bash
rpack
```

On Linux with a TUN proxy active, bind directly to your physical interface if desired:

```bash
rpack --interface wlp4s0
```

Subcommands are also available for scripting:

```bash
# Sign in once via microsoft.com/link or terminal QR code
rpack login

# Check auth status or remove saved session
rpack whoami
rpack logout

# List accessible Realms
rpack list

# Compare Realm Marketplace packs against local premium_cache
rpack diff

# Dry run without downloading
rpack sync

# Download and install missing or outdated packs with backup
rpack sync --edge-probe --apply

# Test download and unpack into a staging directory
rpack sync --force-all --edge-probe --stage-dir ./tmp_stage
```

The standalone session is stored with `0600` permissions on Unix at `~/.local/share/rpack/auth.json` on Linux, `%LOCALAPPDATA%\rpack\auth.json` on Windows, and `~/Library/Application Support/rpack/auth.json` on macOS.

## Scope and Limitations

- **Marketplace Packs Only**: Custom packs marked `isMarketplacePack: false` have no PlayFab CDN URL and are reported as skipped.
- **Desktop PC Only**: Android is currently out of scope due to Scoped Storage restrictions on `Android/data`.
- **No DRM Bypass**: `rpack` downloads and extracts the exact encrypted packages served by official Microsoft CDNs without decrypting or modifying them.

## License

MIT — see [LICENSE](LICENSE).
