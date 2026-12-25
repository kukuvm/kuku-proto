//! Built-in Auto-Rotating Diagnostic Logger, `tracing` Subscriber Bridge & Android ADB Mirror.
//!
//! Designed so non-crash issues (lag/2–5 FPS, unexpected Relay fallback, TUN/VPN blackholes,
//! hardware decoder stalls, QoS downgrades, disconnects) always leave concise, privacy-redacted
//! evidence that:
//! 1. **Self-manages & auto-recycles on disk**: 2 rotating files (`kuku-diag.log` + `kuku-diag.1.log`,
//!    capped at `384 KiB` each = `<= 768 KiB` total) + automatic 7-day garbage collection + 3s flood
//!    coalescing + sticky `WARN`/`ERROR` ring so critical errors are never evicted by noisy `INFO`s.
//! 2. **Customer Feedback Ready**: [`get_diagnostic_log_snapshot`] exports a compact, subnet-safe
//!    redacted log excerpt (preserving IPv4 class like `192.168.*.*:17582`, `198.18.*.*`, `47.99.*.*`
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
const VERBOSE_FLAG_NAME: &str = "verbose.flag";
const MAX_SEGMENT_BYTES: u64 = 384 * 1024;
const MAX_AGE_SECS: u64 = 7 * 24 * 3600;
const GC_EVERY_N_WRITES: u64 = 200;
const DEDUP_WINDOW: Duration = Duration::from_secs(3);
const RECENT_RING_CAP: usize = 320;
const STICKY_ALERT_CAP: usize = 80;
const MAX_EXPORT_CHARS: usize = 48_000;
const MAX_LINE_CHARS: usize = 512;
const DIAG_WRITER_QUEUE_CAP: usize = 512;
const DIAG_FLUSH_TIMEOUT: Duration = Duration::from_millis(500);

static DIAG_VERBOSE_ENV: OnceLock<bool> = OnceLock::new();
static DIAG_VERBOSE_CACHED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static DIAG_VERBOSE_LAST_POLL_SECS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
static DIAG_VERBOSE_FLAG_PATH: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();
static DIAG_MEMORY_ONLY: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Enables or disables memory-only diagnostic logging (used by USB Portable Mode so no log
/// files are written to host `%TEMP%` or USB flash unless explicitly exported).
pub fn set_diag_memory_only(memory_only: bool) {
    DIAG_MEMORY_ONLY.store(memory_only, std::sync::atomic::Ordering::SeqCst);
}

/// Returns `true` when diagnostic logs are restricted to the in-memory ring buffer only.
pub fn is_diag_memory_only() -> bool {
    DIAG_MEMORY_ONLY.load(std::sync::atomic::Ordering::SeqCst)
}

fn parse_verbose_env_flag() -> bool {
    for key in ["KUKU_DIAG_VERBOSE", "KUKU_LOG"] {
        if let Ok(raw) = std::env::var(key) {
            let v = raw.trim().to_ascii_lowercase();
            if matches!(v.as_str(), "1" | "true" | "yes" | "on" | "debug" | "trace" | "verbose")
                || v.contains("debug")
                || v.contains("trace")
            {
                return true;
            }
        }
    }
    false
}

fn monotonic_coarse_secs() -> u64 {
    static BOOT: OnceLock<Instant> = OnceLock::new();
    BOOT.get_or_init(Instant::now).elapsed().as_secs()
}

/// Returns `true` when opt-in verbose diagnostics are active via `KUKU_DIAG_VERBOSE=1`
/// (`KUKU_LOG=debug`) or `<data_dir>/diagnostics/verbose.flag` (hot-polled at most once every 2s).
pub fn is_diag_verbose() -> bool {
    if *DIAG_VERBOSE_ENV.get_or_init(parse_verbose_env_flag) {
        return true;
    }
    let now_s = monotonic_coarse_secs();
    let prev_s = DIAG_VERBOSE_LAST_POLL_SECS.load(std::sync::atomic::Ordering::Relaxed);
    if now_s.saturating_sub(prev_s) >= 2
        && DIAG_VERBOSE_LAST_POLL_SECS
            .compare_exchange(
                prev_s,
                now_s,
                std::sync::atomic::Ordering::Relaxed,
                std::sync::atomic::Ordering::Relaxed,
            )
            .is_ok()
    {
        let flag_exists = DIAG_VERBOSE_FLAG_PATH
            .get()
            .and_then(|m| m.lock().ok())
            .and_then(|g| g.as_ref().map(|p| p.exists()))
            .unwrap_or(false);
        DIAG_VERBOSE_CACHED.store(flag_exists, std::sync::atomic::Ordering::Relaxed);
        return flag_exists;
    }
    DIAG_VERBOSE_CACHED.load(std::sync::atomic::Ordering::Relaxed)
}

/// Records an opt-in verbose diagnostic trace (`[INFO] [<category>] [verbose] ...`) only when
/// [`is_diag_verbose`] is enabled.
pub fn record_diag_verbose(category: &str, message: &str) {
    if is_diag_verbose() {
        record_diag(DiagLevel::Info, category, &format!("[verbose] {message}"));
    }
}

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
    let mut out = raw.to_owned();

    // 0. Redact HTTP Cookie / Set-Cookie header lines BEFORE flattening newlines so a single
    //    header does not swallow subsequent log lines in multi-line crash dumps.
    for marker in ["set-cookie:", "cookie:"] {
        let mut search_from = 0usize;
        while search_from < out.len() {
            let lower_tail = out[search_from..].to_ascii_lowercase();
            let Some(rel) = lower_tail.find(marker) else {
                break;
            };
            let idx = search_from + rel;
            let val_start = idx + marker.len();
            let ws_skip = out[val_start..]
                .bytes()
                .take_while(|b| matches!(b, b' ' | b'\t'))
                .count();
            let val_start = val_start + ws_skip;
            let rest = &out[val_start..];
            if rest.starts_with("<REDACTED>") {
                search_from = val_start + "<REDACTED>".len();
                continue;
            }
            let val_len = rest.find(['\r', '\n']).unwrap_or(rest.len());
            if val_len == 0 {
                search_from = val_start;
                continue;
            }
            out.replace_range(val_start..val_start + val_len, "<REDACTED>");
            search_from = val_start + "<REDACTED>".len();
        }
    }

    out = out.replace(['\r', '\n'], " ");

    // 1. Scrub OS user home paths
    for prefix in ["/Users/", "/home/", "C:\\Users\\", "c:\\Users\\", "C:/Users/", "c:/Users/"] {
        let sep = if prefix.contains('\\') { '\\' } else { '/' };
        let mut search_from = 0usize;
        while let Some(rel) = out[search_from..].find(prefix) {
            let idx = search_from + rel;
            let start_user = idx + prefix.len();
            let rest = &out[start_user..];
            let end_rel = rest
                .find(|c: char| {
                    c == sep || c == '/' || c == '\\' || c.is_whitespace() || matches!(c, '"' | '\'' | ':' | ',')
                })
                .unwrap_or(rest.len());
            if end_rel == 0 {
                search_from = start_user;
                continue;
            }
            if rest.starts_with("<USER>") {
                search_from = start_user + "<USER>".len();
                continue;
            }
            let replacement = format!("{prefix}<USER>");
            out.replace_range(idx..start_user + end_rel, &replacement);
            search_from = start_user + "<USER>".len();
        }
    }

    // 2a. Redact PEM private key blocks (`-----BEGIN ... PRIVATE KEY-----` .. `-----END ... PRIVATE KEY-----`)
    while let Some(begin_idx) = out.find("-----BEGIN ") {
        let after_begin = begin_idx + "-----BEGIN ".len();
        let Some(hdr_end_rel) = out[after_begin..].find("-----") else {
            break;
        };
        let label = &out[after_begin..after_begin + hdr_end_rel];
        if !label.to_ascii_uppercase().contains("PRIVATE KEY") {
            break;
        }
        let end_marker = format!("-----END {label}-----");
        if let Some(end_rel) = out[after_begin + hdr_end_rel + 5..].find(&end_marker) {
            let end_idx = after_begin + hdr_end_rel + 5 + end_rel + end_marker.len();
            out.replace_range(begin_idx..end_idx, "[REDACTED_PRIVATE_KEY]");
        } else {
            out.replace_range(begin_idx..out.len(), "[REDACTED_PRIVATE_KEY]");
            break;
        }
    }

    // 2b. Case-insensitive scrubbing of Bearer/Basic headers and KV/JSON secrets
    for marker in ["bearer ", "authorization: basic "] {
        let mut search_from = 0usize;
        while search_from < out.len() {
            let lower_tail = out[search_from..].to_ascii_lowercase();
            let Some(rel) = lower_tail.find(marker) else {
                break;
            };
            let idx = search_from + rel;
            let val_start = idx + marker.len();
            let ws_skip = out[val_start..]
                .bytes()
                .take_while(|b| matches!(b, b' ' | b'\t'))
                .count();
            let val_start = val_start + ws_skip;
            let rest = &out[val_start..];
            if rest.starts_with("<REDACTED>") {
                search_from = val_start + "<REDACTED>".len();
                continue;
            }
            let val_len = rest
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '&' | '"' | '\'' | ',' | ';' | ')' | ']' | '}')
                })
                .unwrap_or(rest.len());
            if val_len == 0 {
                search_from = val_start;
                continue;
            }
            out.replace_range(val_start..val_start + val_len, "<REDACTED>");
            search_from = val_start + "<REDACTED>".len();
        }
    }

    for key in [
        "access_token",
        "refresh_token",
        "totp_secret",
        "recovery_code",
        "private_key",
        "security_pin",
        "passphrase",
        "password",
        "api_key",
        "secret",
        "token",
        "totp",
        "pin",
    ] {
        let mut search_from = 0usize;
        while search_from < out.len() {
            let lower_tail = out[search_from..].to_ascii_lowercase();
            let Some(rel) = lower_tail.find(key) else {
                break;
            };
            let idx = search_from + rel;
            let after_key = idx + key.len();
            let prev_byte = if idx > 0 {
                out.as_bytes().get(idx - 1).copied()
            } else {
                None
            };
            // Skip partial identifier prefixes like `pinned=` or `tokens_per_sec=`.
            let valid_left = prev_byte
                .is_none_or(|b| !b.is_ascii_alphanumeric() && b != b'_');
            if !valid_left {
                search_from = after_key;
                continue;
            }
            let mut cursor = after_key;
            let bytes = out.as_bytes();
            let mut quoted_key = false;
            if prev_byte == Some(b'"') && bytes.get(cursor) == Some(&b'"') {
                quoted_key = true;
                cursor += 1;
            }
            while bytes.get(cursor).is_some_and(|b| matches!(b, b' ' | b'\t')) {
                cursor += 1;
            }
            let sep = bytes.get(cursor).copied();
            let is_kv = sep == Some(b'=') || (sep == Some(b':') && (quoted_key || key != "pin"));
            if !is_kv {
                search_from = after_key;
                continue;
            }
            cursor += 1;
            while bytes.get(cursor).is_some_and(|b| matches!(b, b' ' | b'\t')) {
                cursor += 1;
            }
            let mut val_quoted = false;
            if bytes.get(cursor) == Some(&b'"') {
                val_quoted = true;
                cursor += 1;
            }
            let rest = &out[cursor..];
            if rest.starts_with("<REDACTED>") {
                search_from = cursor + "<REDACTED>".len();
                continue;
            }
            let val_len = if val_quoted {
                rest.find(['"', '\r', '\n']).unwrap_or(rest.len())
            } else {
                rest.find(|c: char| {
                    c.is_whitespace() || matches!(c, '&' | '"' | '\'' | ',' | ';' | ')' | ']' | '}')
                })
                .unwrap_or(rest.len())
            };
            if val_len == 0 {
                search_from = cursor;
                continue;
            }
            out.replace_range(cursor..cursor + val_len, "<REDACTED>");
            search_from = cursor + "<REDACTED>".len();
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
/// subnet-preserving IPv4 and IPv6 masking (`192.168.1.7:17582` -> `192.168.*.*:17582`,
/// `[fdeb:9669:b057:0:103f:4d93:4808:7f81]:17582` -> `[fdeb:9669:*:*]:17582`,
/// `[2408:8220:4a11:12::88]:17582` -> `[2408:8220:*:*]:17582`) so LAN vs Fake-IP TUN vs Tailscale
/// vs ISP Global IPv6 vs Public Relay remains 100% diagnosable without exposing exact customer IPs!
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
            let v6_masked = mask_ipv6_subnet_preserving(word);
            out.push_str(&mask_ipv4_subnet_preserving(&v6_masked));
        }
        out.push_str(nl);
    }
    out
}

fn is_ip_token_delimiter(c: char) -> bool {
    matches!(
        c,
        '[' | ']'
            | '('
            | ')'
            | '{'
            | '}'
            | '<'
            | '>'
            | '"'
            | '\''
            | ','
            | ';'
            | '='
            | '/'
            | '?'
            | '&'
            | '|'
            | '!'
    )
}

fn mask_parsed_ipv6_subnet_preserving(
    raw_lit: &str,
    require_unbracketed_guard: bool,
) -> Option<String> {
    if raw_lit.bytes().filter(|&b| b == b':').count() < 2 {
        return None;
    }
    let (addr_part, zone_opt) = match raw_lit.split_once('%') {
        Some((a, z)) => {
            if z.is_empty()
                || !z
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            {
                return None;
            }
            (a, Some(z))
        }
        None => (raw_lit, None),
    };
    let v6 = addr_part.parse::<std::net::Ipv6Addr>().ok()?;
    let segs = v6.segments();
    let has_single_colon = addr_part.replace("::", "").contains(':');
    if require_unbracketed_guard
        && !has_single_colon
        && !v6.is_loopback()
        && !v6.is_unspecified()
        && v6.to_ipv4_mapped().is_none()
        && !addr_part.bytes().any(|b| b.is_ascii_digit())
        && !(0x2000..=0x3fff).contains(&segs[0])
        && segs[0] < 0xfc00
    {
        return None;
    }
    if v6.is_loopback() || v6.is_unspecified() {
        return Some(raw_lit.to_owned());
    }
    if let Some(v4) = v6.to_ipv4_mapped() {
        if v4.is_loopback() || v4.is_unspecified() {
            return Some(raw_lit.to_owned());
        }
        let o = v4.octets();
        return Some(match zone_opt {
            Some(z) => format!("::ffff:{}.{}.*.*%{z}", o[0], o[1]),
            None => format!("::ffff:{}.{}.*.*", o[0], o[1]),
        });
    }
    Some(match zone_opt {
        Some(z) => format!("{:x}:{:x}:*:*%{z}", segs[0], segs[1]),
        None => format!("{:x}:{:x}:*:*", segs[0], segs[1]),
    })
}

fn mask_ipv6_subnet_preserving(word: &str) -> String {
    if word.bytes().filter(|&b| b == b':').count() < 2 {
        return word.to_owned();
    }
    let bytes = word.as_bytes();
    let mut out = String::with_capacity(word.len());
    let mut span_start: Option<usize> = None;

    let flush_span = |start: usize, end: usize, out: &mut String| {
        let span = &word[start..end];
        if span.bytes().filter(|&b| b == b':').count() < 2 {
            out.push_str(span);
            return;
        }
        let is_bracketed =
            start > 0 && end < bytes.len() && bytes[start - 1] == b'[' && bytes[end] == b']';
        let core = span.trim_end_matches('.');
        let dot_suffix = &span[core.len()..];
        if let Some(masked) = mask_parsed_ipv6_subnet_preserving(core, !is_bracketed) {
            out.push_str(&masked);
            out.push_str(dot_suffix);
            return;
        }
        if !is_bracketed
            && !core.ends_with("::")
            && let Some(stripped) = core.strip_suffix(':')
            && let Some(masked) = mask_parsed_ipv6_subnet_preserving(stripped, true)
        {
            out.push_str(&masked);
            out.push(':');
            out.push_str(dot_suffix);
            return;
        }
        out.push_str(span);
    };

    for (idx, ch) in word.char_indices() {
        if is_ip_token_delimiter(ch) {
            if let Some(start) = span_start.take() {
                flush_span(start, idx, &mut out);
            }
            out.push(ch);
        } else if span_start.is_none() {
            span_start = Some(idx);
        }
    }
    if let Some(start) = span_start {
        flush_span(start, word.len(), &mut out);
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
                if (s.len() > 1 && s.starts_with('0'))
                    || (part == 0 && s == "0")
                    || s.parse::<u8>().is_err()
                {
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
                let prefix_bytes = &bytes[..start];
                let is_version_kv = [
                    b"app_version=".as_slice(),
                    b"host_version=".as_slice(),
                    b"version=".as_slice(),
                    b"ver=".as_slice(),
                ]
                .iter()
                .any(|p| {
                    prefix_bytes.len() >= p.len()
                        && prefix_bytes[prefix_bytes.len() - p.len()..].eq_ignore_ascii_case(p)
                });
                if !is_version_kv {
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
        (None, Some(pkg))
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
    if let Ok(meta) = fs::metadata(&active)
        && meta.len() >= MAX_SEGMENT_BYTES {
            let _ = fs::remove_file(&rotated);
            let _ = fs::rename(&active, &rotated);
            let rot_line = format!(
                "{} [INFO] [diag.gc] rotated previous {} KiB segment\n",
                format_timestamp_now(),
                meta.len() / 1024
            );
            let _ = fs::write(&active, rot_line.as_bytes());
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
        if keep_active_log && (fname == ACTIVE_LOG_NAME || fname == VERBOSE_FLAG_NAME) {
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

fn run_gc_dirs(primary_dir: &Path, android_mirror_dir: Option<&Path>, data_dir: &Path) {
    gc_stale_files_in_dir(primary_dir, true);
    if let Some(ext) = android_mirror_dir {
        gc_stale_files_in_dir(ext, true);
    }
    let crash_dir = data_dir.join("crash_guard");
    if crash_dir.is_dir() {
        gc_stale_files_in_dir(&crash_dir, false);
    }
}

fn run_gc(inner: &DiagInner) {
    run_gc_dirs(
        &inner.primary_dir,
        inner.android_mirror_dir.as_deref(),
        &inner.data_dir,
    );
}

enum DiagWriteCmd {
    Append {
        primary_dir: PathBuf,
        android_mirror_dir: Option<PathBuf>,
        line: String,
        gc_data_dir: Option<PathBuf>,
    },
    Clear {
        primary_dir: PathBuf,
        android_mirror_dir: Option<PathBuf>,
        line: String,
    },
    Flush(std::sync::mpsc::SyncSender<()>),
}

static DIAG_WRITER_TX: OnceLock<Option<std::sync::mpsc::SyncSender<DiagWriteCmd>>> =
    OnceLock::new();

fn diag_writer_tx() -> Option<&'static std::sync::mpsc::SyncSender<DiagWriteCmd>> {
    DIAG_WRITER_TX
        .get_or_init(|| {
            let (tx, rx) = std::sync::mpsc::sync_channel::<DiagWriteCmd>(DIAG_WRITER_QUEUE_CAP);
            let spawned = std::thread::Builder::new()
                .name("kuku-diag-writer".to_owned())
                .spawn(move || {
                    while let Ok(cmd) = rx.recv() {
                        match cmd {
                            DiagWriteCmd::Append {
                                primary_dir,
                                android_mirror_dir,
                                line,
                                gc_data_dir,
                            } => {
                                append_line_with_rotation(&primary_dir, &line);
                                if let Some(ref ext) = android_mirror_dir {
                                    append_line_with_rotation(ext, &line);
                                }
                                if let Some(ref data_dir) = gc_data_dir {
                                    run_gc_dirs(
                                        &primary_dir,
                                        android_mirror_dir.as_deref(),
                                        data_dir,
                                    );
                                }
                            }
                            DiagWriteCmd::Clear {
                                primary_dir,
                                android_mirror_dir,
                                line,
                            } => {
                                for dir in std::iter::once(&primary_dir)
                                    .chain(android_mirror_dir.iter())
                                {
                                    let _ = fs::remove_file(dir.join(ACTIVE_LOG_NAME));
                                    let _ = fs::remove_file(dir.join(ROTATED_LOG_NAME));
                                }
                                append_line_with_rotation(&primary_dir, &line);
                                if let Some(ref ext) = android_mirror_dir {
                                    append_line_with_rotation(ext, &line);
                                }
                            }
                            DiagWriteCmd::Flush(ack) => {
                                let _ = ack.try_send(());
                            }
                        }
                    }
                });
            if spawned.is_ok() { Some(tx) } else { None }
        })
        .as_ref()
}

fn enqueue_diag_cmd(cmd: DiagWriteCmd) {
    if let Some(tx) = diag_writer_tx() {
        let _ = tx.try_send(cmd);
    }
}

fn flush_diag_writer(timeout: Duration) {
    if is_diag_memory_only() {
        return;
    }
    let Some(tx) = DIAG_WRITER_TX.get().and_then(Option::as_ref) else {
        return;
    };
    let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel::<()>(1);
    if tx.try_send(DiagWriteCmd::Flush(ack_tx)).is_ok() {
        let _ = ack_rx.recv_timeout(timeout);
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

fn emit_formatted_line(
    inner: &mut DiagInner,
    ts: &str,
    level: DiagLevel,
    category: &str,
    clean_msg: &str,
) -> Option<DiagWriteCmd> {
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

    if is_diag_memory_only() {
        return None;
    }
    inner.write_count = inner.write_count.saturating_add(1);
    let gc_data_dir = if inner.write_count.is_multiple_of(GC_EVERY_N_WRITES) {
        Some(inner.data_dir.clone())
    } else {
        None
    };
    Some(DiagWriteCmd::Append {
        primary_dir: inner.primary_dir.clone(),
        android_mirror_dir: inner.android_mirror_dir.clone(),
        line,
        gc_data_dir,
    })
}

type FlushedDedup = (DiagLevel, String, String, Option<DiagWriteCmd>);

fn flush_dedup_streak(inner: &mut DiagInner, ts: &str) -> Option<FlushedDedup> {
    let streak = inner.last_dedup.take()?;
    if streak.repeats > 0 {
        let summary = format!("{} (repeated {} more times)", streak.message, streak.repeats);
        let cmd = emit_formatted_line(inner, ts, streak.level, &streak.category, &summary);
        Some((streak.level, streak.category, summary, cmd))
    } else {
        None
    }
}

/// Initializes the global auto-rotating diagnostic logger, hydrates previous-session rings,
/// runs 7-day startup GC, and installs the zero-dependency `tracing` subscriber bridge.
pub fn init_diagnostic_logger(product: &str, app_version: &str, data_dir: &Path) {
    let memory_only = is_diag_memory_only();
    let primary_dir = data_dir.join("diagnostics");
    if !memory_only {
        let _ = fs::create_dir_all(&primary_dir);
    }
    let (android_mirror_dir, android_pkg_id) = if memory_only {
        (None, None)
    } else {
        resolve_android_external_diag_dir(data_dir)
    };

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
    if !memory_only {
        run_gc(&inner);
        hydrate_rings_from_disk(&mut inner);
    }

    let verbose_flag = inner.primary_dir.join(VERBOSE_FLAG_NAME);
    let initial_flag_verbose = verbose_flag.exists();
    let flag_lock = DIAG_VERBOSE_FLAG_PATH.get_or_init(|| Mutex::new(None));
    if let Ok(mut g) = flag_lock.lock() {
        *g = Some(verbose_flag);
    }
    DIAG_VERBOSE_CACHED.store(initial_flag_verbose, std::sync::atomic::Ordering::Relaxed);
    DIAG_VERBOSE_LAST_POLL_SECS.store(monotonic_coarse_secs(), std::sync::atomic::Ordering::Relaxed);

    if let Some(existing) = DIAG_STATE.get() {
        if let Ok(mut g) = existing.lock() {
            *g = inner;
        }
    } else {
        let _ = DIAG_STATE.set(Mutex::new(inner));
    }

    let _ = tracing::subscriber::set_global_default(KuKuTracingDiagSubscriber);
    let verbose_now = is_diag_verbose();
    record_diag(
        DiagLevel::Info,
        "app.boot",
        &format!(
            "product={} version={} os={}/{} pid={}{}",
            product,
            app_version,
            std::env::consts::OS,
            std::env::consts::ARCH,
            std::process::id(),
            if verbose_now { " diag_verbose=true" } else { "" }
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
    let ts = format_timestamp_now();
    let (flushed, emitted_cmd) = {
        let Ok(mut inner) = lock.lock() else {
            return;
        };

        let now = Instant::now();
        if let Some(ref mut prev) = inner.last_dedup
            && prev.level == level
            && prev.category == cat
            && prev.message == clean_msg
            && now.saturating_duration_since(prev.started_at) <= DEDUP_WINDOW
        {
            prev.repeats = prev.repeats.saturating_add(1);
            return;
        }
        let flushed = flush_dedup_streak(&mut inner, &ts);
        let emitted_cmd = emit_formatted_line(&mut inner, &ts, level, cat, &clean_msg);
        inner.last_dedup = Some(DedupStreak {
            level,
            category: cat.to_owned(),
            message: clean_msg.clone(),
            started_at: now,
            repeats: 0,
        });
        (flushed, emitted_cmd)
    };
    if let Some((f_lvl, f_cat, f_msg, f_cmd)) = flushed {
        if let Some(cmd) = f_cmd {
            enqueue_diag_cmd(cmd);
        }
        mirror_to_android_logcat(f_lvl, &f_cat, &f_msg);
    }
    if let Some(cmd) = emitted_cmd {
        enqueue_diag_cmd(cmd);
    }
    mirror_to_android_logcat(level, cat, &clean_msg);
}

/// Exports a bounded diagnostic log snapshot for UI preview or Customer Feedback upload.
/// When `for_upload` is `true`, applies subnet-preserving IPv4/IPv6 masking via [`scrub_diagnostic_upload_text`].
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
    let ts = format_timestamp_now();
    let (flushed, snapshot) = {
        let Ok(mut inner) = lock.lock() else {
            return DiagnosticLogSnapshot {
                log_text: String::new(),
                total_lines: 0,
                warn_error_count: 0,
                log_file_path: String::new(),
                adb_pull_hint: None,
            };
        };
        let flushed = flush_dedup_streak(&mut inner, &ts);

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
                .filter(|alert| !recent_full.contains(alert))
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

        (
            flushed,
            DiagnosticLogSnapshot {
                log_text: capped_text,
                total_lines,
                warn_error_count,
                log_file_path: display_path,
                adb_pull_hint,
            },
        )
    };
    if let Some((f_lvl, f_cat, f_msg, f_cmd)) = flushed {
        if let Some(cmd) = f_cmd {
            enqueue_diag_cmd(cmd);
        }
        mirror_to_android_logcat(f_lvl, &f_cat, &f_msg);
    }
    flush_diag_writer(DIAG_FLUSH_TIMEOUT);
    snapshot
}

/// Clears both in-memory diagnostic rings and on-disk rotating log segments.
pub fn clear_diagnostic_logs() {
    let Some(lock) = DIAG_STATE.get() else {
        return;
    };
    let ts = format_timestamp_now();
    let clear_msg = "diagnostic logs cleared by user";
    let clear_cmd = {
        let Ok(mut inner) = lock.lock() else {
            return;
        };
        inner.recent_lines.clear();
        inner.sticky_alerts.clear();
        inner.last_dedup = None;
        match emit_formatted_line(&mut inner, &ts, DiagLevel::Info, "diag.gc", clear_msg) {
            Some(DiagWriteCmd::Append {
                primary_dir,
                android_mirror_dir,
                line,
                ..
            }) => Some(DiagWriteCmd::Clear {
                primary_dir,
                android_mirror_dir,
                line,
            }),
            _ => None,
        }
    };
    if let Some(cmd) = clear_cmd {
        enqueue_diag_cmd(cmd);
    }
    mirror_to_android_logcat(DiagLevel::Info, "diag.gc", clear_msg);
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
            Level::DEBUG | Level::TRACE => {
                metadata.target().starts_with("kuku") && is_diag_verbose()
            }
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
            Level::DEBUG | Level::TRACE
                if meta.target().starts_with("kuku") && is_diag_verbose() =>
            {
                DiagLevel::Info
            }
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
    fn scrub_local_redacts_json_kv_headers_and_pem_keys() {
        let pem_begin = concat!("-----BEGIN ", "PRIVATE KEY-----");
        let pem_end = concat!("-----END ", "PRIVATE KEY-----");
        let raw = format!(
            "{{\"access_token\":\"jwt_xyz\",\"totp_secret\": \"JBSWY3DPEHPK3PXP\",\"api_key\":\"sk-123\"}} PASSWORD=s3cr3t Authorization: Basic dXNlcjpwYXNz\nCookie: sid=abcdef123; session=tok999\nrecovery_code=AAAA-BBBB passphrase=hunter2 {pem_begin}\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBK\n{pem_end} pinned=true"
        );
        let out = scrub_diagnostic_local_text(&raw);
        for leaked in [
            "jwt_xyz",
            "JBSWY3DPEHPK3PXP",
            "sk-123",
            "s3cr3t",
            "dXNlcjpwYXNz",
            "abcdef123",
            "tok999",
            "AAAA-BBBB",
            "hunter2",
            "MIIEvgIBADAN",
        ] {
            assert!(!out.contains(leaked), "leaked {leaked} in: {out}");
        }
        assert!(out.contains("[REDACTED_PRIVATE_KEY]"), "got: {out}");
        assert!(out.contains("pinned=true"), "word boundary preserved: {out}");
    }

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
    fn scrub_upload_masks_ipv6_subnets_while_preserving_timestamps_loopback_and_rust_paths() {
        let ticket_net_env = "2026-12-13T01:39:47.056+08:00 [INFO] [net.env] flavor=Full lan_ips=[\"192.168.1.7:17582\", \"[fdeb:9669:b057:0:103f:4d93:4808:7f81]:17582\", \"[2408:8220:4a11:12::88]:17582\"] tun_active=true phys_egress=Some((192.168.1.7, Some(14))) phys_egress_v6=Some((2408:8220:4a11:12::88, Some(14)))";
        let out = scrub_diagnostic_upload_text(ticket_net_env);
        assert!(
            out.contains("2026-12-13T01:39:47.056+08:00"),
            "ISO timestamp must stay intact: {out}"
        );
        assert!(
            out.contains("\"192.168.*.*:17582\""),
            "IPv4 LAN subnet must be masked: {out}"
        );
        assert!(
            out.contains("\"[fdeb:9669:*:*]:17582\""),
            "ULA IPv6 must preserve /32 prefix only: {out}"
        );
        assert!(
            out.contains("\"[2408:8220:*:*]:17582\""),
            "Global unicast IPv6 must preserve /32 prefix only: {out}"
        );
        assert!(
            out.contains("phys_egress=Some((192.168.*.*, Some(14)))"),
            "phys_egress IPv4 must be masked: {out}"
        );
        assert!(
            out.contains("phys_egress_v6=Some((2408:8220:*:*, Some(14)))"),
            "phys_egress_v6 IPv6 must be masked: {out}"
        );
        assert!(!out.contains("b057"), "leaked IPv6 hextet: {out}");
        assert!(!out.contains("7f81"), "leaked IPv6 IID: {out}");
        assert!(!out.contains("4a11"), "leaked IPv6 /48 hextet: {out}");

        let mixed = "ll=[fe80::1%en0]:17582 url=udp://[2408:8220:4a11:12::88]:17582 ip=240e:390:1234::1 mapped=[::ffff:192.168.31.9]:17582 lo6=[::1]:17582 unspec=:: lo_map=::ffff:127.0.0.1 zero_map=::ffff:0.0.0.0 path1=foo::bar path2=cafe::beef";
        let mixed_out = scrub_diagnostic_upload_text(mixed);
        assert!(mixed_out.contains("ll=[fe80:0:*:*%en0]:17582"), "got: {mixed_out}");
        assert!(mixed_out.contains("url=udp://[2408:8220:*:*]:17582"), "got: {mixed_out}");
        assert!(mixed_out.contains("ip=240e:390:*:*"), "got: {mixed_out}");
        assert!(mixed_out.contains("mapped=[::ffff:192.168.*.*]:17582"), "got: {mixed_out}");
        assert!(mixed_out.contains("lo6=[::1]:17582"), "got: {mixed_out}");
        assert!(mixed_out.contains("unspec=::"), "got: {mixed_out}");
        assert!(mixed_out.contains("lo_map=::ffff:127.0.0.1"), "got: {mixed_out}");
        assert!(mixed_out.contains("zero_map=::ffff:0.0.0.0"), "got: {mixed_out}");
        assert!(mixed_out.contains("path1=foo::bar"), "got: {mixed_out}");
        assert!(mixed_out.contains("path2=cafe::beef"), "got: {mixed_out}");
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

    #[test]
    fn scrub_upload_preserves_versions_while_masking_lan_and_wan_ips() {
        let raw = "build 0.1.9.001 version=0.1.9.100 app_version=1.2.3.4 host_version=2.3.4.5 ver=3.4.5.6 lan=192.168.1.10:17582 wan=27.37.1.2:443 lo=127.0.0.1:17581";
        let out = scrub_diagnostic_upload_text(raw);
        assert!(out.contains("build 0.1.9.001"), "got: {out}");
        assert!(out.contains("version=0.1.9.100"), "got: {out}");
        assert!(out.contains("app_version=1.2.3.4"), "got: {out}");
        assert!(out.contains("host_version=2.3.4.5"), "got: {out}");
        assert!(out.contains("ver=3.4.5.6"), "got: {out}");
        assert!(out.contains("lan=192.168.*.*:17582"), "got: {out}");
        assert!(out.contains("wan=27.37.*.*:443"), "got: {out}");
        assert!(out.contains("lo=127.0.0.1:17581"), "got: {out}");
        assert!(!out.contains("192.168.1.10"), "got: {out}");
        assert!(!out.contains("27.37.1.2"), "got: {out}");
    }

    #[test]
    fn scrub_upload_handles_multibyte_utf8_with_digits_and_multiple_home_paths() {
        let perm_msg = "开启本机被控前请先完成授权：屏幕采集权限（X11 libX11 或 Wayland grim）、键鼠控制权限（执行 sudo usermod -aG input $USER 重新登录授权 /dev/uinput，或安装 libxtst6 / ydotool）";
        let perm_out = scrub_diagnostic_upload_text(perm_msg);
        assert_eq!(perm_out, perm_msg);

        let zh_ip = scrub_diagnostic_upload_text("连接地址192.168.1.7:17582失败");
        assert_eq!(zh_ip, "连接地址192.168.*.*:17582失败");

        let zh_ver = scrub_diagnostic_upload_text("版本version=0.1.9.011");
        assert_eq!(zh_ver, "版本version=0.1.9.011");

        let zh_ver_4seg = scrub_diagnostic_upload_text("版本version=1.2.3.4");
        assert_eq!(zh_ver_4seg, "版本version=1.2.3.4");

        let multi_home = scrub_diagnostic_upload_text(
            "copy /Users/alice/a to /Users/bob/b and /home/charlie/c or /home/<USER>/d /home/dave/e",
        );
        assert_eq!(
            multi_home,
            "copy /Users/<USER>/a to /Users/<USER>/b and /home/<USER>/c or /home/<USER>/d /home/<USER>/e"
        );
    }
}
