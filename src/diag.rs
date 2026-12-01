//! Built-in Auto-Rotating Diagnostic Logger, `tracing` Subscriber Bridge & Android ADB Mirror.
//!
//! Designed so non-crash issues (lag/2–5 FPS, unexpected Relay fallback, TUN/VPN blackholes,
//! hardware decoder stalls, QoS downgrades, disconnects) always leave concise, privacy-redacted
//! evidence that:
//! 1. **Self-manages & auto-recycles on disk**: 2 rotating files (`kuku-diag.log` + `kuku-diag.1.log`,
//!    capped at `384 KiB` each = `<= 768 KiB` total) + automatic 7-day garbage collection + 3s flood
//!    coalescing + sticky `WARN`/`ERROR` ring so critical errors are never evicted by noisy `INFO`s.
//! 2. **Customer Feedback Ready**: [`get_diagnostic_log_snapshot`] exports a compact, subnet-safe
//!    redacted log excerpt (preserving IPv4 class like `192.168.*.*:17582`, `198.18.*.*`, `203.0.*.*`
//!    so LAN vs Fake-IP TUN vs Public Relay remains 100% diagnosable without exposing exact IPs/PII).
//! 3. **Direct `adb` Readability on Release-Signed Android APKs**:
//!    - Mirrors every event to Android native `logcat` under tag `KuKuDiag` (`adb logcat -d -s KuKuDiag`),
//!    - Mirrors rotating files to `/sdcard/Android/data/<pkg>/files/diagnostics/kuku-diag.log`
//!      (zero storage permissions required on Android 10–16, directly readable via `adb shell cat` /
//!      `adb pull` even on non-debuggable release APKs!).

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};
use tracing::field::{Field, Visit};
use tracing::{Event, Id, Level, Metadata, Subscriber};

pub const DIAG_LOG_ANDROID_TAG: &str = "KuKuDiag";

const ACTIVE_LOG_NAME: &str = "kuku-diag.log";
const ROTATED_LOG_NAME: &str = "kuku-diag.1.log";
const MAX_SEGMENT_BYTES: u64 = 384 * 1024;
const MAX_AGE_SECS: u64 = 7 * 24 * 3600;
const GC_EVERY_N_WRITES: u64 = 200;
const DEDUP_WINDOW: Duration = Duration::from_secs(3);
const RECENT_RING_CAP: usize = 320;
const STICKY_ALERT_CAP: usize = 80;
const MAX_EXPORT_CHARS: usize = 48_000;
const MAX_LINE_CHARS: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DiagLevel {
    Info,
    Warn,
    Error,
}

impl DiagLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }

    pub fn parse_str(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "error" | "err" | "fatal" => Self::Error,
            "warn" | "warning" => Self::Warn,
            _ => Self::Info,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticLogSnapshot {
    pub log_text: String,
    pub total_lines: usize,
    pub warn_error_count: usize,
    pub log_file_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adb_pull_hint: Option<String>,
}

struct DedupStreak {
    level: DiagLevel,
    category: String,
    message: String,
    started_at: Instant,
    repeats: u32,
}

struct DiagInner {
    product: String,
    app_version: String,
    data_dir: PathBuf,
    primary_dir: PathBuf,
    android_mirror_dir: Option<PathBuf>,
    android_pkg_id: Option<String>,
    recent_lines: VecDeque<(DiagLevel, String)>,
    sticky_alerts: VecDeque<String>,
    last_dedup: Option<DedupStreak>,
    write_count: u64,
}

static DIAG_STATE: OnceLock<Mutex<DiagInner>> = OnceLock::new();

fn format_timestamp_now() -> String {
    chrono::Local::now().format("%Y-%m-%dT%H:%M:%S%.3f%:z").to_string()
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_owned()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

/// Scrubs credentials, home-directory usernames, query secrets (`token=`/`pin=`/`password=`), and
/// emails while keeping local network addresses intact for local `adb`/desktop debugging.
pub fn scrub_diagnostic_local_text(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let mut out = raw.replace(['\r', '\n'], " ");

    // 1. Scrub OS user home paths
    for prefix in ["/Users/", "/home/", "C:\\Users\\", "c:\\Users\\", "C:/Users/", "c:/Users/"] {
        let sep = if prefix.contains('\\') { '\\' } else { '/' };
        while let Some(idx) = out.find(prefix) {
            let start_user = idx + prefix.len();
            let rest = &out[start_user..];
            let end_rel = rest
                .find(|c: char| {
                    c == sep || c == '/' || c == '\\' || c.is_whitespace() || matches!(c, '"' | '\'' | ':' | ',')
                })
                .unwrap_or(rest.len());
            if end_rel == 0 || rest.starts_with("<USER>") {
                break;
            }
            let replacement = format!("{prefix}<USER>");
            out.replace_range(idx..start_user + end_rel, &replacement);
        }
    }

    // 2. Scrub Bearer tokens & query/KV secrets (`token=`, `pin=`, `password=`, `access_token=`, `refresh_token=`, `secret=`)
    for marker in [
        "Bearer ",
        "bearer ",
        "access_token=",
        "refresh_token=",
        "token=",
        "security_pin=",
        "pin=",
        "password=",
        "secret=",
    ] {
        let mut search_from = 0usize;
        while let Some(rel) = out[search_from..].find(marker) {
            let idx = search_from + rel;
            let val_start = idx + marker.len();
            let rest = &out[val_start..];
            if rest.starts_with("<REDACTED>") {
                search_from = val_start + "<REDACTED>".len();
                continue;
            }
            let val_len = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '&' | '"' | '\'' | ',' | ';' | ')' | ']' | '}'))
                .unwrap_or(rest.len());
            if val_len == 0 {
                search_from = val_start;
                continue;
            }
            out.replace_range(val_start..val_start + val_len, "<REDACTED>");
            search_from = val_start + "<REDACTED>".len();
        }
    }

    // 3. Scrub email tokens while preserving normal words & local IPs
    let mut scrubbed = String::with_capacity(out.len());
    let mut first = true;
    for word in out.split(' ') {
        if !first {
            scrubbed.push(' ');
        }
        first = false;
        let trimmed = word.trim_matches(|c: char| {
            matches!(c, '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | '"' | '\'' | ',' | ';')
        });
        if trimmed.contains('@') {
            let candidate = match trimmed.rsplit_once('=') {
                Some((_, val)) if val.contains('@') => val,
                _ => trimmed,
            };
            let parts: Vec<&str> = candidate.split('@').collect();
            if parts.len() == 2
                && !parts[0].is_empty()
                && parts[1].contains('.')
                && !parts[1].starts_with('.')
            {
                scrubbed.push_str(&word.replace(candidate, "<EMAIL>"));
                continue;
            }
        }
        scrubbed.push_str(word);
    }
    scrubbed
}

/// Privacy-safe scrubber for Cloud Feedback uploads: applies [`scrub_diagnostic_local_text`] PLUS
/// subnet-preserving IPv4 masking (`192.168.1.7:17582` -> `192.168.*.*:17582`, `198.18.0.89:443` ->
/// `198.18.*.*:443`, `203.0.113.25:17690` -> `203.0.*.*:17690`) so LAN vs Fake-IP TUN vs Tailscale
/// vs Public Relay remains 100% diagnosable without exposing exact customer IP addresses!
pub fn scrub_diagnostic_upload_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for line in raw.split_inclusive('\n') {
        let (body, nl) = match line.strip_suffix('\n') {
            Some(b) => (b, "\n"),
            None => (line, ""),
        };
        let local_clean = scrub_diagnostic_local_text(body);
        let mut first = true;
        for word in local_clean.split(' ') {
            if !first {
                out.push(' ');
            }
            first = false;
            out.push_str(&mask_ipv4_subnet_preserving(word));
        }
        out.push_str(nl);
    }
    out
}

fn mask_ipv4_subnet_preserving(word: &str) -> String {
    let bytes = word.as_bytes();
    let mut res = String::with_capacity(word.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            // Try scanning `a.b.c.d`
            let start = i;
            let mut j = i;
            let mut octets: Vec<&str> = Vec::with_capacity(4);
            let mut valid = true;
            for part in 0..4 {
                let p_start = j;
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                let p_len = j - p_start;
                if p_len == 0 || p_len > 3 {
                    valid = false;
                    break;
                }
                let s = &word[p_start..j];
                if s.parse::<u8>().is_err() {
                    valid = false;
                    break;
                }
                octets.push(s);
                if part < 3 {
                    if j < bytes.len() && bytes[j] == b'.' {
                        j += 1;
                    } else {
                        valid = false;
                        break;
                    }
                }
            }
            let boundary_before = start == 0
                || !bytes[start - 1].is_ascii_alphanumeric() && bytes[start - 1] != b'.';
            let boundary_after =
                j == bytes.len() || (!bytes[j].is_ascii_alphanumeric() && bytes[j] != b'.');
            if valid && octets.len() == 4 && boundary_before && boundary_after {
                let full = &word[start..j];
                if full == "127.0.0.1" || full == "0.0.0.0" {
                    res.push_str(full);
                } else {
                    let _ = write!(res, "{}.{}.*.*", octets[0], octets[1]);
                }
                i = j;
                continue;
            }
        }
        let ch = word[i..].chars().next().unwrap();
        res.push(ch);
        i += ch.len_utf8();
    }
    res
}

fn extract_android_pkg_from_data_dir(data_dir: &Path) -> Option<String> {
    let s = data_dir.to_string_lossy();
    for seg in s.split('/') {
        if seg.starts_with("com.kukuvm.") {
            return Some(seg.to_owned());
        }
    }
    None
}

fn resolve_android_external_diag_dir(data_dir: &Path) -> (Option<PathBuf>, Option<String>) {
    #[cfg(target_os = "android")]
    {
        let pkg = extract_android_pkg_from_data_dir(data_dir)
            .unwrap_or_else(|| "com.kukuvm.remote.full".to_owned());
        for base in [
            format!("/sdcard/Android/data/{pkg}/files/diagnostics"),
            format!("/storage/emulated/0/Android/data/{pkg}/files/diagnostics"),
        ] {
            let p = PathBuf::from(&base);
            if fs::create_dir_all(&p).is_ok() {
                return (Some(p), Some(pkg));
            }
        }
        return (None, Some(pkg));
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = extract_android_pkg_from_data_dir(data_dir);
        (None, None)
    }
}

#[cfg(target_os = "android")]
fn mirror_to_android_logcat(level: DiagLevel, category: &str, msg: &str) {
    use std::ffi::CString;
    #[link(name = "log")]
    unsafe extern "C" {
        fn __android_log_write(
            prio: libc::c_int,
            tag: *const libc::c_char,
            text: *const libc::c_char,
        ) -> libc::c_int;
    }
    let prio: libc::c_int = match level {
        DiagLevel::Info => 4,  // ANDROID_LOG_INFO
        DiagLevel::Warn => 5,  // ANDROID_LOG_WARN
        DiagLevel::Error => 6, // ANDROID_LOG_ERROR
    };
    let line = format!("[{category}] {msg}");
    if let (Ok(c_tag), Ok(c_msg)) = (CString::new(DIAG_LOG_ANDROID_TAG), CString::new(line)) {
        unsafe {
            let _ = __android_log_write(prio, c_tag.as_ptr(), c_msg.as_ptr());
        }
    }
}

#[cfg(not(target_os = "android"))]
fn mirror_to_android_logcat(_level: DiagLevel, _category: &str, _msg: &str) {}

fn append_line_with_rotation(dir: &Path, line: &str) {
    let active = dir.join(ACTIVE_LOG_NAME);
    let rotated = dir.join(ROTATED_LOG_NAME);
    if let Ok(meta) = fs::metadata(&active) {
        if meta.len() >= MAX_SEGMENT_BYTES {
            let _ = fs::remove_file(&rotated);
            let _ = fs::rename(&active, &rotated);
            let rot_line = format!(
                "{} [INFO] [diag.gc] rotated previous {} KiB segment\n",
                format_timestamp_now(),
                meta.len() / 1024
            );
            let _ = fs::write(&active, rot_line.as_bytes());
        }
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&active) {
        let _ = f.write_all(line.as_bytes());
        let _ = f.write_all(b"\n");
    }
}

fn gc_stale_files_in_dir(dir: &Path, keep_active_log: bool) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let now = SystemTime::now();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if keep_active_log && fname == ACTIVE_LOG_NAME {
            continue;
        }
        let is_temp = fname.ends_with(".tmp");
        let expired = fs::metadata(&path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|mtime| now.duration_since(mtime).ok())
            .is_some_and(|age| age.as_secs() >= MAX_AGE_SECS);
        if is_temp || expired {
            let _ = fs::remove_file(&path);
        }
    }
}

fn run_gc(inner: &DiagInner) {
    gc_stale_files_in_dir(&inner.primary_dir, true);
    if let Some(ref ext) = inner.android_mirror_dir {
        gc_stale_files_in_dir(ext, true);
    }
    let crash_dir = inner.data_dir.join("crash_guard");
    if crash_dir.is_dir() {
        gc_stale_files_in_dir(&crash_dir, false);
    }
}

fn parse_line_level(line: &str) -> DiagLevel {
    if line.contains(" [ERROR] ") {
        DiagLevel::Error
    } else if line.contains(" [WARN] ") {
        DiagLevel::Warn
    } else {
        DiagLevel::Info
    }
}

fn hydrate_rings_from_disk(inner: &mut DiagInner) {
    for fname in [ROTATED_LOG_NAME, ACTIVE_LOG_NAME] {
        let p = inner.primary_dir.join(fname);
        let Ok(raw) = fs::read_to_string(&p) else {
            continue;
        };
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let lvl = parse_line_level(trimmed);
            if inner.recent_lines.len() >= RECENT_RING_CAP {
                inner.recent_lines.pop_front();
            }
            inner.recent_lines.push_back((lvl, trimmed.to_owned()));
            if matches!(lvl, DiagLevel::Warn | DiagLevel::Error) {
                if inner.sticky_alerts.len() >= STICKY_ALERT_CAP {
                    inner.sticky_alerts.pop_front();
                }
                inner.sticky_alerts.push_back(trimmed.to_owned());
            }
        }
    }
}

fn emit_formatted_line(inner: &mut DiagInner, level: DiagLevel, category: &str, clean_msg: &str) {
    let ts = format_timestamp_now();
    let line = format!("{ts} [{}] [{category}] {clean_msg}", level.as_str());

    if inner.recent_lines.len() >= RECENT_RING_CAP {
        inner.recent_lines.pop_front();
    }
    inner.recent_lines.push_back((level, line.clone()));

    if matches!(level, DiagLevel::Warn | DiagLevel::Error) {
        if inner.sticky_alerts.len() >= STICKY_ALERT_CAP {
            inner.sticky_alerts.pop_front();
        }
        inner.sticky_alerts.push_back(line.clone());
    }

    append_line_with_rotation(&inner.primary_dir, &line);
    if let Some(ref ext) = inner.android_mirror_dir {
        append_line_with_rotation(ext, &line);
    }
    mirror_to_android_logcat(level, category, clean_msg);

    inner.write_count = inner.write_count.saturating_add(1);
    if inner.write_count % GC_EVERY_N_WRITES == 0 {
        run_gc(inner);
    }
}

fn flush_dedup_streak(inner: &mut DiagInner) {
    if let Some(streak) = inner.last_dedup.take() {
        if streak.repeats > 0 {
            let summary = format!("{} (repeated {} more times)", streak.message, streak.repeats);
            emit_formatted_line(inner, streak.level, &streak.category, &summary);
        }
    }
}

/// Initializes the global auto-rotating diagnostic logger, hydrates previous-session rings,
/// runs 7-day startup GC, and installs the zero-dependency `tracing` subscriber bridge.
pub fn init_diagnostic_logger(product: &str, app_version: &str, data_dir: &Path) {
    let primary_dir = data_dir.join("diagnostics");
    let _ = fs::create_dir_all(&primary_dir);
    let (android_mirror_dir, android_pkg_id) = resolve_android_external_diag_dir(data_dir);

    let mut inner = DiagInner {
        product: product.to_owned(),
        app_version: app_version.to_owned(),
        data_dir: data_dir.to_path_buf(),
        primary_dir,
        android_mirror_dir,
        android_pkg_id,
        recent_lines: VecDeque::with_capacity(RECENT_RING_CAP),
        sticky_alerts: VecDeque::with_capacity(STICKY_ALERT_CAP),
        last_dedup: None,
        write_count: 0,
    };
    run_gc(&inner);
    hydrate_rings_from_disk(&mut inner);

    if let Some(existing) = DIAG_STATE.get() {
        if let Ok(mut g) = existing.lock() {
            *g = inner;
        }
    } else {
        let _ = DIAG_STATE.set(Mutex::new(inner));
    }

    let _ = tracing::subscriber::set_global_default(KuKuTracingDiagSubscriber);
    record_diag(
        DiagLevel::Info,
        "app.boot",
        &format!(
            "product={} version={} os={}/{} pid={}",
            product,
            app_version,
            std::env::consts::OS,
            std::env::consts::ARCH,
            std::process::id()
        ),
    );
}

/// Records a structured diagnostic event (automatically scrubbed, flood-coalesced, rotated, and
/// mirrored to Android `logcat` + `/sdcard/Android/data/<pkg>/files/diagnostics/kuku-diag.log`).
pub fn record_diag(level: DiagLevel, category: &str, message: &str) {
    let clean_cat: String = category
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'))
        .take(48)
        .collect();
    let cat = if clean_cat.is_empty() {
        "app"
    } else {
        clean_cat.as_str()
    };
    let clean_msg = truncate_chars(&scrub_diagnostic_local_text(message.trim()), MAX_LINE_CHARS);
    if clean_msg.is_empty() {
        return;
    }

    if matches!(level, DiagLevel::Warn | DiagLevel::Error) {
        crate::crash::record_crash_breadcrumb(&format!("[{}] [{}] {}", level.as_str(), cat, clean_msg));
    }

    let Some(lock) = DIAG_STATE.get() else {
        mirror_to_android_logcat(level, cat, &clean_msg);
        return;
    };
    let Ok(mut inner) = lock.lock() else {
        return;
    };

    let now = Instant::now();
    if let Some(ref mut prev) = inner.last_dedup {
        if prev.level == level
            && prev.category == cat
            && prev.message == clean_msg
            && now.saturating_duration_since(prev.started_at) <= DEDUP_WINDOW
        {
            prev.repeats = prev.repeats.saturating_add(1);
            return;
        }
    }
    flush_dedup_streak(&mut inner);
    emit_formatted_line(&mut inner, level, cat, &clean_msg);
    inner.last_dedup = Some(DedupStreak {
        level,
        category: cat.to_owned(),
        message: clean_msg,
        started_at: now,
        repeats: 0,
    });
}

/// Exports a bounded diagnostic log snapshot for UI preview or Customer Feedback upload.
/// When `for_upload` is `true`, applies subnet-preserving IPv4 masking via [`scrub_diagnostic_upload_text`].
pub fn get_diagnostic_log_snapshot(
    max_lines: usize,
    warn_only: bool,
    for_upload: bool,
) -> DiagnosticLogSnapshot {
    let limit = max_lines.clamp(20, 400);
    let Some(lock) = DIAG_STATE.get() else {
        return DiagnosticLogSnapshot {
            log_text: String::new(),
            total_lines: 0,
            warn_error_count: 0,
            log_file_path: String::new(),
            adb_pull_hint: None,
        };
    };
    let Ok(mut inner) = lock.lock() else {
        return DiagnosticLogSnapshot {
            log_text: String::new(),
            total_lines: 0,
            warn_error_count: 0,
            log_file_path: String::new(),
            adb_pull_hint: None,
        };
    };
    flush_dedup_streak(&mut inner);

    let mut selected: Vec<String> = Vec::with_capacity(limit + 32);
    if warn_only {
        let start = inner.sticky_alerts.len().saturating_sub(limit);
        for line in inner.sticky_alerts.iter().skip(start) {
            selected.push(line.clone());
        }
    } else {
        let recent_full_start = inner.recent_lines.len().saturating_sub(limit);
        let recent_full: Vec<&String> = inner
            .recent_lines
            .iter()
            .skip(recent_full_start)
            .map(|(_, s)| s)
            .collect();
        // Keep sticky WARN/ERROR lines that already scrolled out of `recent_full` (up to half the budget)
        let max_sticky_prepend = (limit / 2).max(1);
        let mut missing_alerts: Vec<String> = inner
            .sticky_alerts
            .iter()
            .filter(|alert| !recent_full.iter().any(|r| *r == *alert))
            .cloned()
            .collect();
        if missing_alerts.len() > max_sticky_prepend {
            let drop_n = missing_alerts.len() - max_sticky_prepend;
            missing_alerts.drain(..drop_n);
        }
        let recent_budget = limit.saturating_sub(missing_alerts.len());
        let recent_start = inner.recent_lines.len().saturating_sub(recent_budget);
        selected.extend(missing_alerts);
        for (_, line) in inner.recent_lines.iter().skip(recent_start) {
            selected.push(line.clone());
        }
    }

    let warn_error_count = inner.sticky_alerts.len();
    let total_lines = selected.len();

    let header = format!(
        "# KuKu Diagnostics · product={} version={} os={}/{} alerts={}\n",
        inner.product,
        inner.app_version,
        std::env::consts::OS,
        std::env::consts::ARCH,
        warn_error_count,
    );
    let mut body = String::with_capacity(header.len() + selected.len() * 96);
    body.push_str(&header);
    for l in &selected {
        body.push_str(l);
        body.push('\n');
    }
    let final_text = if for_upload {
        scrub_diagnostic_upload_text(&body)
    } else {
        body
    };
    let capped_text = if final_text.chars().count() > MAX_EXPORT_CHARS {
        let skip = final_text.chars().count() - MAX_EXPORT_CHARS;
        final_text.chars().skip(skip).collect()
    } else {
        final_text
    };

    let display_path = inner
        .android_mirror_dir
        .as_ref()
        .unwrap_or(&inner.primary_dir)
        .join(ACTIVE_LOG_NAME)
        .to_string_lossy()
        .into_owned();

    let adb_pull_hint = inner.android_pkg_id.as_ref().map(|pkg| {
        format!(
            "adb shell cat /sdcard/Android/data/{pkg}/files/diagnostics/{ACTIVE_LOG_NAME}  |  adb logcat -d -s {DIAG_LOG_ANDROID_TAG}"
        )
    });

    DiagnosticLogSnapshot {
        log_text: capped_text,
        total_lines,
        warn_error_count,
        log_file_path: display_path,
        adb_pull_hint,
    }
}

/// Clears both in-memory diagnostic rings and on-disk rotating log segments.
pub fn clear_diagnostic_logs() {
    let Some(lock) = DIAG_STATE.get() else {
        return;
    };
    let Ok(mut inner) = lock.lock() else {
        return;
    };
    inner.recent_lines.clear();
    inner.sticky_alerts.clear();
    inner.last_dedup = None;
    for dir in std::iter::once(&inner.primary_dir).chain(inner.android_mirror_dir.iter()) {
        let _ = fs::remove_file(dir.join(ACTIVE_LOG_NAME));
        let _ = fs::remove_file(dir.join(ROTATED_LOG_NAME));
    }
    emit_formatted_line(&mut inner, DiagLevel::Info, "diag.gc", "diagnostic logs cleared by user");
}

// ======================= Zero-Dependency tracing::Subscriber Bridge =======================

struct KuKuTracingDiagSubscriber;

#[derive(Default)]
struct DiagFieldVisitor {
    message: Option<String>,
    extras: Vec<String>,
}

impl Visit for DiagFieldVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let rendered = format!("{value:?}");
        if field.name() == "message" {
            self.message = Some(rendered.trim_matches('"').to_owned());
        } else {
            self.extras.push(format!("{}={}", field.name(), rendered));
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_owned());
        } else {
            self.extras.push(format!("{}={}", field.name(), value));
        }
    }
}

impl Subscriber for KuKuTracingDiagSubscriber {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        match *metadata.level() {
            Level::ERROR | Level::WARN => true,
            Level::INFO => metadata.target().starts_with("kuku"),
            _ => false,
        }
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let meta = event.metadata();
        let diag_level = match *meta.level() {
            Level::ERROR => DiagLevel::Error,
            Level::WARN => DiagLevel::Warn,
            Level::INFO if meta.target().starts_with("kuku") => DiagLevel::Info,
            _ => return,
        };
        let mut visitor = DiagFieldVisitor::default();
        event.record(&mut visitor);
        let mut msg = visitor.message.unwrap_or_default();
        if !visitor.extras.is_empty() {
            if !msg.is_empty() {
                msg.push(' ');
            }
            msg.push_str(&visitor.extras.join(" "));
        }
        if !msg.is_empty() {
            record_diag(diag_level, meta.target(), &msg);
        }
    }

    fn enter(&self, _span: &Id) {}
    fn exit(&self, _span: &Id) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrub_upload_preserves_subnet_class_while_hiding_pii_and_exact_ips() {
        let raw = "2026-12-01 [WARN] [net.connect] user=/Users/alice/kuku email=alice@example.com auth=Bearer secret_jwt_99 url=ws://203.0.113.25:17690/relay?token=abc123&pin=654321 lan=192.168.1.7:17582 tun=198.18.0.89:443 lo=127.0.0.1:17581";
        let out = scrub_diagnostic_upload_text(raw);
        assert!(out.contains("/Users/<USER>/kuku"), "got: {out}");
        assert!(out.contains("email=<EMAIL>"), "got: {out}");
        assert!(out.contains("Bearer <REDACTED>"), "got: {out}");
        assert!(out.contains("token=<REDACTED>"), "got: {out}");
        assert!(out.contains("pin=<REDACTED>"), "got: {out}");
        assert!(out.contains("203.0.*.*:17690"), "got: {out}");
        assert!(out.contains("192.168.*.*:17582"), "got: {out}");
        assert!(out.contains("198.18.*.*:443"), "got: {out}");
        assert!(out.contains("127.0.0.1:17581"), "got: {out}");
        assert!(!out.contains("alice"));
        assert!(!out.contains("secret_jwt_99"));
        assert!(!out.contains("654321"));
        assert!(!out.contains("113.25"));
    }

    #[test]
    fn rotation_coalescing_and_sticky_alerts_survive_info_flood() {
        let tmp = std::env::temp_dir().join(format!("kuku_diag_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        init_diagnostic_logger("kuku-remote", "0.1.8.0023", &tmp);

        record_diag(DiagLevel::Error, "video.decoder", "fatal h264 stall");
        for _ in 0..5 {
            record_diag(DiagLevel::Warn, "net.tun", "phys_sock fallback to tun0");
        }
        for i in 0..40 {
            record_diag(DiagLevel::Info, "net.ping", &format!("heartbeat seq={i}"));
        }

        let snap = get_diagnostic_log_snapshot(20, false, true);
        assert!(snap.warn_error_count >= 2);
        assert!(snap.log_text.contains("fatal h264 stall"), "sticky alert must remain: {}", snap.log_text);
        assert!(snap.log_text.contains("repeated 4 more times"), "dedup summary missing: {}", snap.log_text);
        assert!(tmp.join("diagnostics").join(ACTIVE_LOG_NAME).exists());

        clear_diagnostic_logs();
        let cleared = get_diagnostic_log_snapshot(50, false, false);
        assert_eq!(cleared.warn_error_count, 0);
        let _ = fs::remove_dir_all(&tmp);
    }
}
