//! Multi-threaded HTTP downloader inspired by `gagadown-core`:
//! - `GET Range: bytes=0-0` probe in one round trip (reusing full `200` streams directly)
//! - Aligned work-stealing segment table picking the slowest live range by `drain_time`
//! - Adaptive straggler eviction for stalled or severely slow connections
//! - Buffered positional disk writes (`pwrite` on Unix, `seek_write` on Windows)
//! - Optional Akamai edge-IP probing per CDN cluster with strict TLS SNI + cert checks
//! - Mandatory `User-Agent: libHttpClient/1.0.0.0` for `xforgeassets*.xboxlive.com`

use crate::{XBOX_USER_AGENT, format_bytes, format_rate};
use anyhow::{Context, Result, bail};
use futures_util::StreamExt;
use parking_lot::Mutex;
use reqwest::header::{CONTENT_LENGTH, CONTENT_RANGE, RANGE};
use std::fs::{File, OpenOptions};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use url::Url;

const ALIGN: u64 = 256 * 1024;
const MIN_SPLIT: u64 = 512 * 1024;
const FLUSH_AT: usize = 4 * 1024 * 1024;
const CHUNK_TIMEOUT: Duration = Duration::from_secs(15);
const PROBE_SAMPLE_BYTES: usize = 2 * 1024 * 1024;

/// Known Akamai edge IP candidates for `content1/2.prod.catalog.playfab.com` only.
/// `xforgeassets001/002.xboxlive.com` sit on a separate `CN=*.xboxlive.com` cert map
/// and must never reuse PlayFab or `edgesuite.net` IPs.
const PLAYFAB_EDGE_CANDIDATES: &[&str] = &["23.208.12.166", "23.2.32.180", "23.2.32.183"];

#[derive(Clone, Debug)]
pub struct DownloadOptions {
    pub max_threads: usize,
    pub edge_probe: bool,
    pub use_proxy: bool,
    pub interface: Option<String>,
}

impl Default for DownloadOptions {
    fn default() -> Self {
        Self {
            max_threads: 8,
            edge_probe: false,
            use_proxy: false,
            interface: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct DownloadStats {
    pub bytes: u64,
    pub elapsed: Duration,
    pub splits: u32,
    pub endpoint: String,
    pub workers: usize,
}

#[cfg(windows)]
fn set_sparse(f: &File) {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;
    let mut ret = 0u32;
    // SAFETY: valid open file handle; FSCTL_SET_SPARSE requires no input buffer.
    unsafe {
        DeviceIoControl(
            f.as_raw_handle() as _,
            FSCTL_SET_SPARSE,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            0,
            &mut ret,
            std::ptr::null_mut(),
        );
    }
}

#[cfg(not(windows))]
fn set_sparse(_: &File) {}

fn write_all_at(f: &File, mut buf: &[u8], mut off: u64) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        while !buf.is_empty() {
            let n = f.write_at(buf, off)?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "short write_at",
                ));
            }
            buf = &buf[n..];
            off += n as u64;
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        while !buf.is_empty() {
            let n = f.seek_write(buf, off)?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "short seek_write",
                ));
            }
            buf = &buf[n..];
            off += n as u64;
        }
        Ok(())
    }
}

#[derive(Debug)]
struct Seg {
    start: u64,
    done: u64,
    end: u64,
    pos: u64,
    worker: Option<u32>,
    claimed_at: Option<Instant>,
    window: u64,
    speed: f64,
    reassigned: bool,
    interrupt: CancellationToken,
}

impl Seg {
    fn new(start: u64, done: u64, end: u64) -> Self {
        Self {
            start,
            done,
            end,
            pos: done,
            worker: None,
            claimed_at: None,
            window: 0,
            speed: 0.0,
            reassigned: false,
            interrupt: CancellationToken::new(),
        }
    }

    fn left(&self) -> u64 {
        self.end.saturating_sub(self.pos)
    }

    fn finished(&self) -> bool {
        self.done >= self.end
    }
}

struct Reserve {
    take: usize,
    complete: bool,
    abort: bool,
}

pub(crate) struct SegmentTable {
    #[cfg_attr(not(test), allow(dead_code))]
    pub size: u64,
    segs: Vec<Seg>,
    pub splits: u32,
}

impl SegmentTable {
    pub fn fresh(size: u64, initial_parts: usize, min_split: u64) -> Self {
        let max_parts = (size / min_split).max(1) as usize;
        let parts = initial_parts.max(1).min(max_parts);
        let chunk = size / parts as u64;
        let mut segs = Vec::with_capacity(parts);
        for i in 0..parts {
            let a = i as u64 * chunk;
            let b = if i + 1 == parts {
                size
            } else {
                (i as u64 + 1) * chunk
            };
            segs.push(Seg::new(a, a, b));
        }
        Self {
            size,
            segs,
            splits: 0,
        }
    }

    pub fn all_done(&self) -> bool {
        self.segs.iter().all(Seg::finished)
    }

    pub fn downloaded(&self) -> u64 {
        self.segs.iter().map(|s| s.done - s.start).sum()
    }

    pub fn claim(&mut self, worker: u32, min_split: u64) -> Option<usize> {
        let now = Instant::now();
        let idle = self
            .segs
            .iter()
            .enumerate()
            .filter(|(_, s)| s.worker.is_none() && !s.finished())
            .max_by_key(|(_, s)| s.end - s.done)
            .map(|(i, _)| i);
        if let Some(i) = idle {
            let s = &mut self.segs[i];
            s.worker = Some(worker);
            s.pos = s.done;
            s.claimed_at = Some(now);
            s.window = 0;
            s.speed = 0.0;
            s.reassigned = false;
            if s.interrupt.is_cancelled() {
                s.interrupt = CancellationToken::new();
            }
            return Some(i);
        }

        // Treat unsampled warming workers as average speed to avoid recursive splitting.
        let mut total = 0.0;
        let mut sampled = 0usize;
        for s in &self.segs {
            if s.worker.is_some() && s.speed > 0.0 {
                total += s.speed;
                sampled += 1;
            }
        }
        let average = if sampled == 0 {
            1.0
        } else {
            total / sampled as f64
        };
        let drain_time = |s: &Seg| s.left() as f64 / if s.speed > 0.0 { s.speed } else { average };

        let victim = self
            .segs
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                s.worker.is_some() && !s.interrupt.is_cancelled() && s.left() >= 2 * min_split
            })
            .max_by(|(_, a), (_, b)| drain_time(a).total_cmp(&drain_time(b)))
            .map(|(i, _)| i)?;

        let v = &mut self.segs[victim];
        let mut mid = v.pos + v.left() / 2;
        let aligned = mid.saturating_add(ALIGN / 2) / ALIGN * ALIGN;
        if aligned >= v.pos + min_split && aligned <= v.end - min_split {
            mid = aligned;
        }
        let end = v.end;
        v.end = mid;
        let mut ns = Seg::new(mid, mid, end);
        ns.worker = Some(worker);
        ns.claimed_at = Some(now);
        self.segs.push(ns);
        self.splits += 1;
        Some(self.segs.len() - 1)
    }

    fn reserve(&mut self, idx: usize, len: usize) -> Reserve {
        let s = &mut self.segs[idx];
        let take = (len as u64).min(s.left()) as usize;
        s.pos += take as u64;
        s.window += take as u64;
        Reserve {
            take,
            complete: s.pos >= s.end,
            abort: s.interrupt.is_cancelled(),
        }
    }

    fn commit(&mut self, idx: usize, n: u64) {
        let s = &mut self.segs[idx];
        s.done = (s.done + n).min(s.end);
    }

    fn release(&mut self, idx: usize) {
        let s = &mut self.segs[idx];
        s.worker = None;
        s.pos = s.done;
        s.claimed_at = None;
        s.speed = 0.0;
    }
}

fn parse_content_range_total(v: &str) -> Option<u64> {
    let v = v.trim().strip_prefix("bytes")?.trim();
    let (_, total) = v.split_once('/')?;
    total.trim().parse::<u64>().ok()
}

fn build_dl_client(
    host: &str,
    pinned_addr: Option<SocketAddr>,
    opts: &DownloadOptions,
) -> Result<reqwest::Client> {
    let mut b = reqwest::Client::builder()
        .user_agent(XBOX_USER_AGENT)
        .connect_timeout(Duration::from_secs(10));
    if !opts.use_proxy {
        b = b.no_proxy();
    }
    if let Some(addr) = pinned_addr {
        b = b.resolve_to_addrs(host, &[addr]);
    }
    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    if let Some(ref iface) = opts.interface {
        b = b.interface(iface);
    }
    Ok(b.build()?)
}

async fn resolve_host_addrs(host: &str, port: u16) -> Vec<SocketAddr> {
    let Ok(addrs) = tokio::net::lookup_host((host, port)).await else {
        return Vec::new();
    };
    let mut v6 = Vec::new();
    let mut v4 = Vec::new();
    for addr in addrs {
        if addr.is_ipv6() {
            if !v6.contains(&addr) {
                v6.push(addr);
            }
        } else if !v4.contains(&addr) {
            v4.push(addr);
        }
    }
    // Prefer IPv6 first on direct Chinese ISP routes (empirically ~2.3x faster single-conn).
    v6.extend(v4);
    v6
}

async fn probe_edge_addr(url: &str, host: &str, addr: SocketAddr, opts: &DownloadOptions) -> Option<f64> {
    let client = build_dl_client(host, Some(addr), opts).ok()?;
    let started = Instant::now();
    let resp = tokio::time::timeout(
        Duration::from_secs(6),
        client
            .get(url)
            .header(RANGE, format!("bytes=0-{}", PROBE_SAMPLE_BYTES - 1))
            .send(),
    )
    .await
    .ok()?
    .ok()?;
    if !resp.status().is_success() && resp.status().as_u16() != 206 {
        return None;
    }
    let mut stream = resp.bytes_stream();
    let mut got = 0usize;
    while got < PROBE_SAMPLE_BYTES {
        match tokio::time::timeout(Duration::from_secs(5), stream.next()).await {
            Ok(Some(Ok(chunk))) => got += chunk.len(),
            _ => break,
        }
    }
    if got == 0 {
        return None;
    }
    let dt = started.elapsed().as_secs_f64().max(1e-4);
    Some(got as f64 / dt)
}

async fn select_client(url: &str, opts: &DownloadOptions) -> Result<(reqwest::Client, String)> {
    let parsed = Url::parse(url).context("Invalid download URL")?;
    let host = parsed.host_str().context("Download URL missing host")?;
    let port = parsed.port_or_known_default().unwrap_or(443);

    if opts.use_proxy {
        return Ok((build_dl_client(host, None, opts)?, "proxy".into()));
    }

    let dns_addrs = resolve_host_addrs(host, port).await;
    if !opts.edge_probe {
        if let Some(first) = dns_addrs.first().copied() {
            return Ok((build_dl_client(host, Some(first), opts)?, first.ip().to_string()));
        }
        return Ok((build_dl_client(host, None, opts)?, "system-dns".into()));
    }

    let mut candidates: Vec<SocketAddr> = dns_addrs.into_iter().take(2).collect();
    if host.ends_with(".prod.catalog.playfab.com") {
        for raw in PLAYFAB_EDGE_CANDIDATES {
            if let Ok(ip) = raw.parse() {
                let sa = SocketAddr::new(ip, port);
                if !candidates.contains(&sa) {
                    candidates.push(sa);
                }
            }
        }
    }

    println!("  [edge] probing {} address(es) for {host}:", candidates.len());
    let mut best: Option<(SocketAddr, f64)> = None;
    for addr in candidates {
        match probe_edge_addr(url, host, addr, opts).await {
            Some(rate) => {
                println!("    - {:34} {}", addr.ip(), format_rate(rate));
                if best.is_none_or(|(_, b)| rate > b) {
                    best = Some((addr, rate));
                }
            }
            None => println!("    - {:34} failed", addr.ip()),
        }
    }

    if let Some((addr, _)) = best {
        Ok((build_dl_client(host, Some(addr), opts)?, addr.ip().to_string()))
    } else {
        Ok((build_dl_client(host, None, opts)?, "system-dns".into()))
    }
}

struct DlCtx {
    client: reqwest::Client,
    url: String,
    file: Arc<File>,
    table: Mutex<SegmentTable>,
    cancel: CancellationToken,
    fatal: Mutex<Option<anyhow::Error>>,
    active: AtomicUsize,
}

impl DlCtx {
    fn fail(&self, err: anyhow::Error) {
        let mut g = self.fatal.lock();
        if g.is_none() {
            *g = Some(err);
        }
        self.cancel.cancel();
    }
}

pub async fn download_file(
    url: &str,
    dest: &Path,
    opts: &DownloadOptions,
) -> Result<DownloadStats> {
    let (client, endpoint) = select_client(url, opts).await?;
    let started = Instant::now();

    // Probe size & Range capability in one round trip (gagadown-core pattern).
    let probe_resp = tokio::time::timeout(
        CHUNK_TIMEOUT,
        client.get(url).header(RANGE, "bytes=0-0").send(),
    )
    .await
    .context("Probe request timed out")?
    .with_context(|| format!("Probe request failed for {url}"))?;

    let status = probe_resp.status();
    let part_path = dest.with_extension("zip.part");
    if let Some(parent) = part_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    if status.as_u16() == 200 {
        // Server ignored Range: stream this response directly instead of reconnecting.
        let expected = probe_resp
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());
        let mut file = tokio::fs::File::create(&part_path).await?;
        let mut stream = probe_resp.bytes_stream();
        let mut written = 0u64;
        loop {
            let chunk = match tokio::time::timeout(CHUNK_TIMEOUT, stream.next()).await {
                Ok(Some(Ok(b))) => b,
                Ok(Some(Err(e))) => {
                    let _ = std::fs::remove_file(&part_path);
                    return Err(e).context("Single-stream read error");
                }
                Ok(None) => break,
                Err(_) => {
                    let _ = std::fs::remove_file(&part_path);
                    bail!("Single-stream download timed out");
                }
            };
            tokio::io::AsyncWriteExt::write_all(&mut file, &chunk).await?;
            written += chunk.len() as u64;
        }
        tokio::io::AsyncWriteExt::flush(&mut file).await?;
        drop(file);
        if let Some(exp) = expected {
            if written != exp {
                let _ = std::fs::remove_file(&part_path);
                bail!("Incomplete single-stream download: {written}/{exp}");
            }
        }
        std::fs::rename(&part_path, dest)?;
        return Ok(DownloadStats {
            bytes: written,
            elapsed: started.elapsed(),
            splits: 0,
            endpoint,
            workers: 1,
        });
    }

    if status.as_u16() != 206 {
        bail!("Probe GET failed: HTTP {status} for {url}");
    }

    let total = probe_resp
        .headers()
        .get(CONTENT_RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_content_range_total)
        .context("Missing valid Content-Range header on HTTP 206 response")?;
    drop(probe_resp);

    let file = OpenOptions::new()
        .create(true)
        .write(true)
        .read(true)
        .truncate(true)
        .open(&part_path)
        .with_context(|| format!("Failed to create {}", part_path.display()))?;
    set_sparse(&file);
    file.set_len(total)?;
    let file = Arc::new(file);

    let max_workers = (total / MIN_SPLIT).max(1) as usize;
    let workers_n = opts.max_threads.max(1).min(max_workers);
    let ctx = Arc::new(DlCtx {
        client,
        url: url.to_string(),
        file,
        table: Mutex::new(SegmentTable::fresh(total, workers_n, MIN_SPLIT)),
        cancel: CancellationToken::new(),
        fatal: Mutex::new(None),
        active: AtomicUsize::new(0),
    });

    let dl_start = Instant::now();
    let mut set = JoinSet::new();
    for wid in 0..workers_n as u32 {
        let c = ctx.clone();
        set.spawn(async move { worker_loop(c, wid).await });
    }

    // Periodic straggler eviction monitor (gagadown-core pattern).
    let monitor_ctx = ctx.clone();
    let mon = tokio::spawn(async move {
        let mut last = Instant::now();
        let mut tick = tokio::time::interval(Duration::from_millis(800));
        tick.tick().await;
        loop {
            tokio::select! {
                _ = monitor_ctx.cancel.cancelled() => break,
                _ = tick.tick() => {
                    let dt = last.elapsed().as_secs_f64().max(1e-3);
                    last = Instant::now();
                    let done = evict_stragglers(&monitor_ctx, dt);
                    if done {
                        break;
                    }
                }
            }
        }
    });

    while let Some(res) = set.join_next().await {
        if let Err(join_err) = res {
            ctx.fail(anyhow::anyhow!("Worker panicked: {join_err}"));
        }
    }
    ctx.cancel.cancel();
    let _ = mon.await;

    if let Some(err) = ctx.fatal.lock().take() {
        let _ = std::fs::remove_file(&part_path);
        return Err(err);
    }

    let (all_done, downloaded, splits) = {
        let t = ctx.table.lock();
        (t.all_done(), t.downloaded(), t.splits)
    };
    if !all_done || downloaded != total {
        let _ = std::fs::remove_file(&part_path);
        bail!("Incomplete download: {downloaded}/{total} bytes");
    }

    drop(ctx);
    std::fs::rename(&part_path, dest)?;
    let elapsed = dl_start.elapsed();
    let _ = format_bytes(total);
    Ok(DownloadStats {
        bytes: total,
        elapsed,
        splits,
        endpoint,
        workers: workers_n,
    })
}

fn evict_stragglers(ctx: &DlCtx, dt: f64) -> bool {
    let mut t = ctx.table.lock();
    if t.all_done() {
        return true;
    }
    let mut speeds = Vec::new();
    for s in &mut t.segs {
        if s.worker.is_some() && s.left() > 0 {
            let inst = s.window as f64 / dt;
            s.speed = if s.speed == 0.0 {
                inst
            } else {
                (s.speed + inst) * 0.5
            };
            speeds.push(s.speed);
        }
    }
    speeds.sort_by(f64::total_cmp);
    let median = speeds.get(speeds.len() / 2).copied().unwrap_or(0.0);
    for s in &mut t.segs {
        let inst = std::mem::take(&mut s.window) as f64 / dt;
        let age = s.claimed_at.map(|c| c.elapsed()).unwrap_or_default();
        if s.worker.is_none()
            || s.left() == 0
            || s.reassigned
            || age < Duration::from_millis(1500)
            || s.pos.saturating_sub(s.done) >= FLUSH_AT as u64
        {
            continue;
        }
        let stalled = inst == 0.0 && median > 64.0 * 1024.0;
        let slow = age > Duration::from_secs(3) && s.speed < median * 0.20 && s.left() > 4 * MIN_SPLIT;
        if stalled || slow {
            s.reassigned = true;
            s.interrupt.cancel();
        }
    }
    false
}

async fn worker_loop(ctx: Arc<DlCtx>, wid: u32) {
    ctx.active.fetch_add(1, Ordering::Relaxed);
    let mut retries = 0u32;
    let mut buf = Vec::with_capacity(FLUSH_AT);

    while !ctx.cancel.is_cancelled() {
        let idx = {
            let mut t = ctx.table.lock();
            if t.all_done() {
                break;
            }
            t.claim(wid, MIN_SPLIT)
        };
        let Some(idx) = idx else {
            break;
        };

        let res = fetch_segment(&ctx, idx, &mut buf).await;
        ctx.table.lock().release(idx);
        match res {
            Ok(()) => retries = 0,
            Err(err) => {
                if ctx.cancel.is_cancelled() {
                    break;
                }
                retries += 1;
                if retries > 4 {
                    ctx.fail(err);
                    break;
                }
                let backoff = Duration::from_millis((250u64 << (retries - 1)).min(2000));
                tokio::time::sleep(backoff).await;
            }
        }
    }
    ctx.active.fetch_sub(1, Ordering::Relaxed);
}

async fn fetch_segment(ctx: &Arc<DlCtx>, idx: usize, buf: &mut Vec<u8>) -> Result<()> {
    let (start_off, end_off, seg_cancel) = {
        let t = ctx.table.lock();
        let s = &t.segs[idx];
        (s.done, s.end, s.interrupt.clone())
    };
    if start_off >= end_off {
        return Ok(());
    }

    let resp = tokio::time::timeout(
        CHUNK_TIMEOUT,
        ctx.client
            .get(&ctx.url)
            .header(RANGE, format!("bytes={start_off}-{}", end_off - 1))
            .send(),
    )
    .await
    .context("Segment request timed out")?
    .context("Segment request failed")?;

    let status = resp.status().as_u16();
    if status != 200 && status != 206 {
        bail!("Segment HTTP {status} for bytes={start_off}-{}", end_off - 1);
    }

    let mut stream = resp.bytes_stream();
    let mut off = start_off;
    buf.clear();
    let aborted = Arc::new(AtomicBool::new(false));

    loop {
        let next = tokio::select! {
            _ = ctx.cancel.cancelled() => {
                aborted.store(true, Ordering::Relaxed);
                break;
            }
            _ = seg_cancel.cancelled() => {
                aborted.store(true, Ordering::Relaxed);
                break;
            }
            item = tokio::time::timeout(CHUNK_TIMEOUT, stream.next()) => item,
        };
        let chunk = match next {
            Ok(Some(Ok(c))) => c,
            Ok(Some(Err(e))) => return Err(e).context("Reading segment chunk failed"),
            Ok(None) => break,
            Err(_) => bail!("Segment chunk read timed out"),
        };

        let r = ctx.table.lock().reserve(idx, chunk.len());
        if r.take > 0 {
            buf.extend_from_slice(&chunk[..r.take]);
        }
        if buf.len() >= FLUSH_AT || r.complete || r.abort {
            flush_buf(ctx, idx, &mut off, buf).await?;
        }
        if r.complete || r.abort {
            break;
        }
    }

    if !buf.is_empty() && !ctx.cancel.is_cancelled() {
        flush_buf(ctx, idx, &mut off, buf).await?;
    }
    Ok(())
}

async fn flush_buf(ctx: &Arc<DlCtx>, idx: usize, off: &mut u64, buf: &mut Vec<u8>) -> Result<()> {
    if buf.is_empty() {
        return Ok(());
    }
    let data = std::mem::take(buf);
    let len = data.len();
    let write_off = *off;
    let file = ctx.file.clone();
    let written = tokio::task::spawn_blocking(move || -> std::io::Result<Vec<u8>> {
        write_all_at(&file, &data, write_off)?;
        Ok(data)
    })
    .await
    .context("Write task panicked")?
    .context("Failed writing segment to disk")?;

    *off += len as u64;
    ctx.table.lock().commit(idx, len as u64);
    *buf = written;
    buf.clear();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segment_table_splits_without_overlap() {
        let mut t = SegmentTable::fresh(10 * 1024 * 1024, 2, MIN_SPLIT);
        let a = t.claim(0, MIN_SPLIT).unwrap();
        let b = t.claim(1, MIN_SPLIT).unwrap();
        assert_ne!(a, b);
        let c = t.claim(2, MIN_SPLIT).unwrap();
        assert_eq!(t.segs.len(), 3);
        assert_eq!(t.splits, 1);

        let mut ranges: Vec<(u64, u64)> = t.segs.iter().map(|s| (s.start, s.end)).collect();
        ranges.sort();
        assert_eq!(ranges[0].0, 0);
        for w in ranges.windows(2) {
            assert_eq!(w[0].1, w[1].0);
        }
        assert_eq!(ranges.last().unwrap().1, t.size);

        let r = t.reserve(c, 1 << 30);
        assert!(r.complete);
    }

    #[test]
    fn parses_content_range() {
        assert_eq!(parse_content_range_total("bytes 0-0/144542034"), Some(144542034));
        assert_eq!(parse_content_range_total("bytes 0-99/*"), None);
        assert_eq!(parse_content_range_total("invalid"), None);
    }
}
