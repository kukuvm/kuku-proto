//! Privacy-first Crash Watchdog & Anonymous Crash Telemetry Contracts (`api.kukuvm.com`).
//!
//! Covers both `KuKuVM` (`kukuvm`) and `KuKu Remote` (`kuku-remote`):
//! 1. **In-Process Hooks**: Rust `std::panic::set_hook`, POSIX `sigaction` (`SIGSEGV`/`SIGBUS`/
//!    `SIGABRT`/`SIGILL`/`SIGFPE`), and Windows `SetUnhandledExceptionFilter` (`0xC0000005`, etc.),
//!    plus sidecar (`qemu-system-aarch64` / WebView) crash capture.
//! 2. **Out-of-Process Crash Watchdog (`--crash-watchdog <pid> <crash_dir>`)**: Monitors parent
//!    process termination (`WaitForSingleObject` + `GetExitCodeProcess` on Windows, `kill(pid, 0)`
//!    on Unix). If the parent exits without calling [`mark_clean_process_exit`], synthesizes a
//!    scrubbed [`LocalCrashPendingReport`] and spawns `--crash-dialog <report_path>` immediately.
//! 3. **Zero-PII Anonymous Upload (`POST https://api.kukuvm.com/v1/public/crash-reports`)**:
//!    Automatically scrubs local usernames, home paths, IPv4s, emails, and tokens, and enforces
//!    explicit opt-in (`consented_fields`) for optional `environment`, `breadcrumbs`, and `user_note`.

use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Dedicated anonymous crash telemetry ingest domain requested by operations spec.
pub const DEFAULT_CRASH_REPORT_API_ORIGIN: &str = "https://api.kukuvm.com";
pub const CRASH_REPORT_API_PATH: &str = "/v1/public/crash-reports";

const MAX_BREADCRUMBS: usize = 20;
const MAX_BACKTRACE_CHARS: usize = 8_000;
const MAX_SUMMARY_CHARS: usize = 1_024;
const MAX_USER_NOTE_CHARS: usize = 2_000;

/// Optional host/runtime environment metadata.
/// Collected locally ONLY so the user can preview what would be shared inside the Crash Dialog;
/// stripped unless `"environment"` is explicitly present in `consented_fields`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CrashEnvironmentMetadata {
    pub os_platform: String,
    pub os_version: String,
    pub cpu_arch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_brand: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_gb: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_or_renderer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
}

/// Locally staged crash report read by `--crash-dialog` (or next-launch recovery modal).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalCrashPendingReport {
    pub report_id: String,
    pub product: String,
    pub app_version: String,
    pub crash_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal_or_code: Option<String>,
    pub error_summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backtrace_scrubbed: Option<String>,
    pub uptime_secs: u64,
    pub occurred_at_ms: u64,
    #[serde(default)]
    pub breadcrumbs_scrubbed: Vec<String>,
    pub env_preview: CrashEnvironmentMetadata,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_file_path: Option<String>,
}

/// Anonymous crash payload uploaded to `POST https://api.kukuvm.com/v1/public/crash-reports`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnonymousCrashReportRequest {
    pub product: String,
    pub app_version: String,
    pub crash_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal_or_code: Option<String>,
    pub error_summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backtrace: Option<String>,
    pub uptime_secs: u64,
    pub occurred_at_ms: u64,
    /// Explicit user-checked optional categories: `"environment"`, `"breadcrumbs"`, `"user_note"`.
    #[serde(default)]
    pub consented_fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<CrashEnvironmentMetadata>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub breadcrumbs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_note: Option<String>,
}

impl AnonymousCrashReportRequest {
    /// Enforces privacy consent on both client and server by stripping any optional field not
    /// explicitly opted into via `consented_fields`, and scrubbing all text fields of PII.
    pub fn into_sanitized(mut self) -> Self {
        let has = |key: &str| {
            self.consented_fields
                .iter()
                .any(|f| f.trim().eq_ignore_ascii_case(key))
        };
        self.product = match self.product.trim().to_ascii_lowercase().as_str() {
            "kukuvm" => "kukuvm".into(),
            _ => "kuku-remote".into(),
        };
        let cleaned_ver: String = self
            .app_version
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
            .collect();
        self.app_version = truncate_chars(&cleaned_ver, 64);
        if self.app_version.is_empty() {
            self.app_version = crate::app_display_version();
        }
        self.crash_kind = truncate_chars(&scrub_crash_text(self.crash_kind.trim()), 64);
        if self.crash_kind.is_empty() {
            self.crash_kind = "abnormal_exit".into();
        }
        self.signal_or_code = self
            .signal_or_code
            .map(|s| truncate_chars(&scrub_crash_text(s.trim()), 120))
            .filter(|s| !s.is_empty());
        self.error_summary = truncate_chars(&scrub_crash_text(self.error_summary.trim()), MAX_SUMMARY_CHARS);
        if self.error_summary.is_empty() {
            self.error_summary = "Unexpected process termination".into();
        }
        self.location = self
            .location
            .map(|s| truncate_chars(&scrub_crash_text(s.trim()), 256))
            .filter(|s| !s.is_empty());
        self.backtrace = self
            .backtrace
            .map(|s| truncate_chars(&scrub_crash_text(s.trim()), MAX_BACKTRACE_CHARS))
            .filter(|s| !s.is_empty());

        if !has("environment") {
            self.environment = None;
        } else if let Some(ref mut env) = self.environment {
            env.os_platform = truncate_chars(env.os_platform.trim(), 48);
            env.os_version = truncate_chars(&scrub_crash_text(env.os_version.trim()), 96);
            env.cpu_arch = truncate_chars(env.cpu_arch.trim(), 32);
            env.cpu_brand = env
                .cpu_brand
                .take()
                .map(|s| truncate_chars(&scrub_crash_text(s.trim()), 96))
                .filter(|s| !s.is_empty());
            env.gpu_or_renderer = env
                .gpu_or_renderer
                .take()
                .map(|s| truncate_chars(&scrub_crash_text(s.trim()), 128))
                .filter(|s| !s.is_empty());
            env.locale = env
                .locale
                .take()
                .map(|s| truncate_chars(s.trim(), 32))
                .filter(|s| !s.is_empty());
        }

        if !has("breadcrumbs") {
            self.breadcrumbs.clear();
        } else {
            self.breadcrumbs = self
                .breadcrumbs
                .into_iter()
                .take(MAX_BREADCRUMBS)
                .map(|b| truncate_chars(&scrub_crash_text(b.trim()), 240))
                .filter(|b| !b.is_empty())
                .collect();
        }

        if !has("user_note") {
            self.user_note = None;
        } else {
            self.user_note = self
                .user_note
                .take()
                .map(|s| truncate_chars(&scrub_crash_text(s.trim()), MAX_USER_NOTE_CHARS))
                .filter(|s| !s.is_empty());
        }

        let mut normalized_consent = Vec::new();
        if self.environment.is_some() {
            normalized_consent.push("environment".to_owned());
        }
        if !self.breadcrumbs.is_empty() {
            normalized_consent.push("breadcrumbs".to_owned());
        }
        if self.user_note.is_some() {
            normalized_consent.push("user_note".to_owned());
        }
        self.consented_fields = normalized_consent;
        self
    }

    pub fn fingerprint(&self) -> String {
        compute_crash_fingerprint(
            &self.product,
            &self.crash_kind,
            self.signal_or_code.as_deref(),
            self.location.as_deref(),
            &self.error_summary,
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnonymousCrashReportResponse {
    pub accepted: bool,
    pub crash_id: String,
    pub fingerprint: String,
}

pub fn compute_crash_fingerprint(
    product: &str,
    crash_kind: &str,
    signal_or_code: Option<&str>,
    location: Option<&str>,
    error_summary: &str,
) -> String {
    let mut h = Sha256::new();
    h.update(product.trim().as_bytes());
    h.update(b"|");
    h.update(crash_kind.trim().as_bytes());
    h.update(b"|");
    h.update(signal_or_code.unwrap_or("").trim().as_bytes());
    h.update(b"|");
    if let Some(loc) = location.filter(|s| !s.trim().is_empty()) {
        h.update(loc.trim().as_bytes());
    } else {
        let head: String = error_summary.trim().chars().take(120).collect();
        h.update(head.as_bytes());
    }
    let digest = h.finalize();
    crate::hex_encode(&digest[..8])
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

/// Scrubs local filesystem usernames, emails, IPv4/IPv6 literals, and bearer/session tokens from crash strings.
pub fn scrub_crash_text(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let mut out = raw.to_owned();

    // 1. Scrub OS user home paths (`/Users/<user>`, `/home/<user>`, `C:\Users\<user>`, `C:/Users/<user>`)
    for prefix in ["/Users/", "/home/", "C:\\Users\\", "c:\\Users\\", "C:/Users/", "c:/Users/"] {
        let sep = if prefix.contains('\\') { '\\' } else { '/' };
        let mut search_from = 0usize;
        while let Some(rel) = out[search_from..].find(prefix) {
            let idx = search_from + rel;
            let start_user = idx + prefix.len();
            let rest = &out[start_user..];
            let end_rel = rest
                .find(|c: char| c == sep || c == '/' || c == '\\' || c.is_whitespace() || c == '"' || c == '\'' || c == ':')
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

    // 2. Scrub Bearer tokens (`Bearer <tok>`)
    for marker in ["Bearer ", "bearer "] {
        let mut search_from = 0usize;
        while let Some(rel) = out[search_from..].find(marker) {
            let idx = search_from + rel;
            let tok_start = idx + marker.len();
            let rest = &out[tok_start..];
            if rest.starts_with("<REDACTED>") {
                search_from = tok_start + "<REDACTED>".len();
                continue;
            }
            let tok_len = rest
                .find(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == ',')
                .unwrap_or(rest.len());
            if tok_len == 0 {
                search_from = tok_start;
                continue;
            }
            out.replace_range(tok_start..tok_start + tok_len, "<REDACTED>");
            search_from = tok_start + "<REDACTED>".len();
        }
    }

    // 3. Scrub token-by-token emails and IPv4 addresses while preserving line structure
    let mut scrubbed = String::with_capacity(out.len());
    for line in out.split_inclusive('\n') {
        let (body, nl) = match line.strip_suffix('\n') {
            Some(b) => (b, "\n"),
            None => (line, ""),
        };
        let mut first = true;
        for word in body.split(' ') {
            if !first {
                scrubbed.push(' ');
            }
            first = false;
            scrubbed.push_str(&scrub_single_token(word));
        }
        scrubbed.push_str(nl);
    }
    scrubbed
}

fn is_crash_ip_token_delimiter(c: char) -> bool {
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

fn should_scrub_ipv6_literal(raw_lit: &str, require_unbracketed_guard: bool) -> bool {
    if raw_lit.bytes().filter(|&b| b == b':').count() < 2 {
        return false;
    }
    let addr_part = match raw_lit.split_once('%') {
        Some((a, z)) => {
            if z.is_empty()
                || !z
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            {
                return false;
            }
            a
        }
        None => raw_lit,
    };
    let Ok(v6) = addr_part.parse::<std::net::Ipv6Addr>() else {
        return false;
    };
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
        return false;
    }
    if v6.is_loopback() || v6.is_unspecified() {
        return false;
    }
    if let Some(v4) = v6.to_ipv4_mapped()
        && (v4.is_loopback() || v4.is_unspecified())
    {
        return false;
    }
    true
}

fn scrub_ipv6_in_token(word: &str) -> String {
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
        if should_scrub_ipv6_literal(core, !is_bracketed) {
            out.push_str("<IPV6>");
            out.push_str(dot_suffix);
            return;
        }
        if !is_bracketed
            && core.ends_with(':')
            && !core.ends_with("::")
            && should_scrub_ipv6_literal(&core[..core.len() - 1], true)
        {
            out.push_str("<IPV6>:");
            out.push_str(dot_suffix);
            return;
        }
        out.push_str(span);
    };

    for (idx, ch) in word.char_indices() {
        if is_crash_ip_token_delimiter(ch) {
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

fn scrub_single_token(word: &str) -> String {
    let trimmed = word.trim_matches(|c: char| {
        matches!(c, '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | '"' | '\'' | ',' | ';')
    });
    if trimmed.contains('@') {
        let parts: Vec<&str> = trimmed.split('@').collect();
        if parts.len() == 2
            && !parts[0].is_empty()
            && parts[1].contains('.')
            && !parts[1].starts_with('.')
        {
            return word.replace(trimmed, "<EMAIL>");
        }
    }
    let v6_scrubbed = scrub_ipv6_in_token(word);
    // Check IPv4 `a.b.c.d` (with optional `:port`)
    let trimmed_v4 = v6_scrubbed.trim_matches(|c: char| {
        matches!(c, '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | '"' | '\'' | ',' | ';')
    });
    let host_part = trimmed_v4.split(':').next().unwrap_or(trimmed_v4);
    let octs: Vec<&str> = host_part.split('.').collect();
    if octs.len() == 4
        && octs[0] != "0"
        && octs.iter().all(|o| {
            !o.is_empty()
                && o.len() <= 3
                && !(o.len() > 1 && o.starts_with('0'))
                && o.chars().all(|c| c.is_ascii_digit())
                && o.parse::<u8>().is_ok()
        })
    {
        // Keep `127.0.0.1` loopback context useful while hiding LAN/WAN IPs.
        if host_part != "127.0.0.1" {
            return v6_scrubbed.replace(host_part, "<IPV4>");
        }
    }
    v6_scrubbed
}

// ======================= Runtime Crash Guardian & Watchdog =======================

#[derive(Debug, Serialize, Deserialize)]
struct ActiveSessionMarker {
    pid: u32,
    product: String,
    app_version: String,
    started_at_ms: u64,
    #[serde(default)]
    breadcrumbs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedPanicRecord {
    pub crash_kind: String,
    pub signal_or_code: Option<String>,
    pub error_summary: String,
    pub location: Option<String>,
    pub backtrace_scrubbed: Option<String>,
    pub uptime_secs: u64,
    pub occurred_at_ms: u64,
}

/// Atomically persists the first panic record for a PID (`crash_<pid>.json`) using
/// `OpenOptions::create_new(true)`, so any secondary/cascading panic in the same process
/// (e.g. a follow-on `tao` iOS RunLoop `AppState` panic triggered after Panic #1) NEVER
/// overwrites the root-cause `location`, `error_summary`, or `backtrace_scrubbed`.
///
/// Returns `Ok(true)` if this call created and wrote the first panic record, or `Ok(false)`
/// if an earlier panic record already existed and was preserved untouched.
pub fn write_panic_record_preserving_first(
    panic_path: &Path,
    rec: &CapturedPanicRecord,
) -> std::io::Result<bool> {
    use std::io::Write;
    let bytes = serde_json::to_vec(rec)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(panic_path)
    {
        Ok(mut f) => {
            f.write_all(&bytes)?;
            let _ = f.flush();
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(err) => Err(err),
    }
}

struct InProcessGuardState {
    pid: u32,
    product: String,
    app_version: String,
    crash_dir: PathBuf,
    started_instant: Instant,
    started_epoch_ms: u64,
    breadcrumbs: Mutex<VecDeque<String>>,
}

static GUARD_STATE: OnceLock<InProcessGuardState> = OnceLock::new();

#[cfg(all(unix, not(target_os = "android"), not(target_os = "ios"), not(target_env = "ohos")))]
static mut POSIX_SIGNAL_FILE_PATH: [u8; 512] = [0u8; 512];
#[cfg(all(unix, not(target_os = "android"), not(target_os = "ios"), not(target_env = "ohos")))]
static mut POSIX_SIGNAL_PATH_LEN: usize = 0;
#[cfg(all(unix, not(target_os = "android"), not(target_os = "ios"), not(target_env = "ohos")))]
static mut POSIX_ACTIVE_FILE_PATH: [u8; 512] = [0u8; 512];
#[cfg(all(unix, not(target_os = "android"), not(target_os = "ios"), not(target_env = "ohos")))]
static mut POSIX_ACTIVE_PATH_LEN: usize = 0;

#[cfg(target_os = "windows")]
static mut WIN_SIGNAL_FILE_PATH_W: [u16; 520] = [0u16; 520];

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn random_report_id() -> String {
    let t = now_ms();
    let pid = std::process::id();
    let mut h = Sha256::new();
    h.update(t.to_le_bytes());
    h.update(pid.to_le_bytes());
    h.update(format!("{:?}", Instant::now()).as_bytes());
    let d = h.finalize();
    format!("cr_{}", crate::hex_encode(&d[..8]))
}

/// Collects local environment metadata ONLY for transparent user preview in the Crash Dialog.
pub fn collect_local_environment_preview() -> CrashEnvironmentMetadata {
    let os_platform = std::env::consts::OS.to_owned();
    let cpu_arch = std::env::consts::ARCH.to_owned();
    let locale = std::env::var("LANG")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.split('.').next().unwrap_or(&s).to_owned());

    #[cfg(target_os = "macos")]
    let (os_version, cpu_brand, memory_gb) = {
        let ver = std::process::Command::new("sw_vers")
            .arg("-productVersion")
            .output()
            .ok()
            .map(|o| format!("macOS {}", String::from_utf8_lossy(&o.stdout).trim()))
            .unwrap_or_else(|| "macOS".into());
        let brand = std::process::Command::new("sysctl")
            .args(["-n", "machdep.cpu.brand_string"])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .filter(|s| !s.is_empty());
        let mem = std::process::Command::new("sysctl")
            .args(["-n", "hw.memsize"])
            .output()
            .ok()
            .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u64>().ok())
            .map(|b| (b / (1024 * 1024 * 1024)) as u32);
        (ver, brand, mem)
    };

    #[cfg(target_os = "windows")]
    let (os_version, cpu_brand, memory_gb) = {
        #[repr(C)]
        struct MemoryStatusEx {
            dw_length: u32,
            dw_memory_load: u32,
            ull_total_phys: u64,
            ull_avail_phys: u64,
            ull_total_page_file: u64,
            ull_avail_page_file: u64,
            ull_total_virtual: u64,
            ull_avail_virtual: u64,
            ull_avail_extended_virtual: u64,
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
        }
        let mem_gb = unsafe {
            let mut ms: MemoryStatusEx = std::mem::zeroed();
            ms.dw_length = std::mem::size_of::<MemoryStatusEx>() as u32;
            if GlobalMemoryStatusEx(&mut ms) != 0 && ms.ull_total_phys > 0 {
                Some(((ms.ull_total_phys + (512 * 1024 * 1024)) / (1024 * 1024 * 1024)) as u32)
            } else {
                None
            }
        };
        let cpu = std::env::var("PROCESSOR_IDENTIFIER")
            .ok()
            .filter(|s| !s.trim().is_empty());
        ("Windows".to_owned(), cpu, mem_gb)
    };

    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    let (os_version, cpu_brand, memory_gb) = {
        let mem = fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("MemTotal:"))
                    .and_then(|l| l.split_whitespace().nth(1))
                    .and_then(|kb| kb.parse::<u64>().ok())
            })
            .map(|kb| ((kb + 524_288) / (1024 * 1024)) as u32);
        (os_platform.clone(), None, mem)
    };

    CrashEnvironmentMetadata {
        os_platform,
        os_version,
        cpu_arch,
        cpu_brand,
        memory_gb,
        gpu_or_renderer: None,
        locale,
    }
}

/// Initializes in-process crash hooks (active session marker, Rust panic hook, and native OS
/// `SIGSEGV`/`SIGABRT` or Win32 `SetUnhandledExceptionFilter` handler).
pub fn init_in_process_crash_hooks(product: &str, app_version: &str, data_dir: &Path) -> PathBuf {
    let crash_dir = data_dir.join("crash_guard");
    let _ = fs::create_dir_all(&crash_dir);
    let pid = std::process::id();
    let started_epoch_ms = now_ms();

    let marker = ActiveSessionMarker {
        pid,
        product: product.to_owned(),
        app_version: app_version.to_owned(),
        started_at_ms: started_epoch_ms,
        breadcrumbs: Vec::new(),
    };
    let active_file = crash_dir.join(format!("active_{pid}.json"));
    if let Ok(json) = serde_json::to_vec(&marker) {
        let _ = fs::write(&active_file, json);
    }

    let _ = GUARD_STATE.set(InProcessGuardState {
        pid,
        product: product.to_owned(),
        app_version: app_version.to_owned(),
        crash_dir: crash_dir.clone(),
        started_instant: Instant::now(),
        started_epoch_ms,
        breadcrumbs: Mutex::new(VecDeque::with_capacity(MAX_BREADCRUMBS)),
    });

    // 1. Install Rust Panic Hook (preserves previous hook)
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic_info| {
        if let Some(st) = GUARD_STATE.get() {
            let msg = if let Some(s) = panic_info.payload().downcast_ref::<&str>() {
                (*s).to_owned()
            } else if let Some(s) = panic_info.payload().downcast_ref::<String>() {
                s.clone()
            } else {
                "Rust thread panicked".to_owned()
            };
            let loc = panic_info
                .location()
                .map(|l| scrub_crash_text(&format!("{}:{}:{}", l.file(), l.line(), l.column())));
            let bt = std::backtrace::Backtrace::force_capture().to_string();
            let rec = CapturedPanicRecord {
                crash_kind: "rust_panic".into(),
                signal_or_code: Some("panic!".into()),
                error_summary: truncate_chars(&scrub_crash_text(&msg), MAX_SUMMARY_CHARS),
                location: loc,
                backtrace_scrubbed: Some(truncate_chars(&scrub_crash_text(&bt), MAX_BACKTRACE_CHARS)),
                uptime_secs: st.started_instant.elapsed().as_secs(),
                occurred_at_ms: now_ms(),
            };
            let panic_path = st.crash_dir.join(format!("crash_{}.json", st.pid));
            let _ = write_panic_record_preserving_first(&panic_path, &rec);
        }
        prev_hook(panic_info);
    }));

    // 2. Install async-signal-safe POSIX fatal signal handler (`SIGSEGV`, `SIGBUS`, `SIGABRT`, `SIGILL`, `SIGFPE`)
    //    plus graceful exit unlink handler (`SIGTERM`, `SIGINT`, `SIGHUP`) so OS shutdown/pkill never triggers
    //    false-positive Crash Report Dialogs.
    #[cfg(all(unix, not(target_os = "android"), not(target_os = "ios"), not(target_env = "ohos")))]
    unsafe {
        let active_str = active_file.to_string_lossy();
        let abytes = active_str.as_bytes();
        if abytes.len() + 1 < 512 {
            std::ptr::copy_nonoverlapping(
                abytes.as_ptr(),
                std::ptr::addr_of_mut!(POSIX_ACTIVE_FILE_PATH).cast::<u8>(),
                abytes.len(),
            );
            *std::ptr::addr_of_mut!(POSIX_ACTIVE_FILE_PATH)
                .cast::<u8>()
                .add(abytes.len()) = 0;
            POSIX_ACTIVE_PATH_LEN = abytes.len();
        }
        let sig_path = crash_dir.join(format!("signal_{pid}.txt"));
        let path_bytes = sig_path.to_string_lossy();
        let bytes = path_bytes.as_bytes();
        if bytes.len() + 1 < 512 {
            std::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                std::ptr::addr_of_mut!(POSIX_SIGNAL_FILE_PATH).cast::<u8>(),
                bytes.len(),
            );
            *std::ptr::addr_of_mut!(POSIX_SIGNAL_FILE_PATH)
                .cast::<u8>()
                .add(bytes.len()) = 0;
            POSIX_SIGNAL_PATH_LEN = bytes.len();
            install_posix_crash_handlers();
        }
    }

    // 3. Install Windows `SetUnhandledExceptionFilter` (`0xC0000005` Access Violation, etc.)
    #[cfg(target_os = "windows")]
    unsafe {
        use std::os::windows::ffi::OsStrExt;
        let sig_path = crash_dir.join(format!("signal_{pid}.txt"));
        let wide: Vec<u16> = sig_path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        if wide.len() < 520 {
            std::ptr::copy_nonoverlapping(
                wide.as_ptr(),
                std::ptr::addr_of_mut!(WIN_SIGNAL_FILE_PATH_W).cast::<u16>(),
                wide.len(),
            );
            install_windows_seh_filter();
        }
    }

    crash_dir
}

/// Appends an anonymized stage breadcrumb (e.g. `"connect_host:macos"`, `"vm_boot:api34"`).
pub fn record_crash_breadcrumb(step: &str) {
    let Some(st) = GUARD_STATE.get() else {
        return;
    };
    let clean = truncate_chars(&scrub_crash_text(step.trim()), 200);
    if clean.is_empty() {
        return;
    }
    let elapsed_s = st.started_instant.elapsed().as_secs();
    let entry = format!("[+{elapsed_s}s] {clean}");
    let snapshot: Vec<String> = if let Ok(mut q) = st.breadcrumbs.lock() {
        if q.len() >= MAX_BREADCRUMBS {
            q.pop_front();
        }
        q.push_back(entry);
        q.iter().cloned().collect()
    } else {
        return;
    };
    let marker = ActiveSessionMarker {
        pid: st.pid,
        product: st.product.clone(),
        app_version: st.app_version.clone(),
        started_at_ms: st.started_epoch_ms,
        breadcrumbs: snapshot,
    };
    let active_file = st.crash_dir.join(format!("active_{}.json", st.pid));
    if let Ok(bytes) = serde_json::to_vec(&marker) {
        let _ = fs::write(&active_file, bytes);
    }
}

/// Marks the current GUI process as cleanly exiting so the out-of-process watchdog exits silently.
pub fn mark_clean_process_exit(data_dir: &Path) {
    let pid = std::process::id();
    let crash_dir = data_dir.join("crash_guard");
    let _ = fs::remove_file(crash_dir.join(format!("active_{pid}.json")));
    let _ = fs::remove_file(crash_dir.join(format!("crash_{pid}.json")));
    let _ = fs::remove_file(crash_dir.join(format!("signal_{pid}.txt")));
}

/// Writes a pending crash report directly (e.g. when a `qemu-system-aarch64` VM sidecar or
/// WebView renderer crashes while the host supervisor stays alive).
pub fn record_component_crash(
    data_dir: &Path,
    product: &str,
    app_version: &str,
    crash_kind: &str,
    signal_or_code: Option<&str>,
    error_summary: &str,
    backtrace: Option<&str>,
) -> Option<LocalCrashPendingReport> {
    let crash_dir = data_dir.join("crash_guard");
    let _ = fs::create_dir_all(&crash_dir);
    let report_id = random_report_id();
    let pending_path = crash_dir.join(format!("pending_{report_id}.json"));
    let breadcrumbs = GUARD_STATE
        .get()
        .and_then(|st| st.breadcrumbs.lock().ok().map(|q| q.iter().cloned().collect()))
        .unwrap_or_default();
    let uptime_secs = GUARD_STATE
        .get()
        .map(|st| st.started_instant.elapsed().as_secs())
        .unwrap_or(0);
    let report = LocalCrashPendingReport {
        report_id,
        product: product.to_owned(),
        app_version: app_version.to_owned(),
        crash_kind: scrub_crash_text(crash_kind),
        signal_or_code: signal_or_code.map(scrub_crash_text),
        error_summary: truncate_chars(&scrub_crash_text(error_summary), MAX_SUMMARY_CHARS),
        location: None,
        backtrace_scrubbed: backtrace.map(|b| truncate_chars(&scrub_crash_text(b), MAX_BACKTRACE_CHARS)),
        uptime_secs,
        occurred_at_ms: now_ms(),
        breadcrumbs_scrubbed: breadcrumbs,
        env_preview: collect_local_environment_preview(),
        pending_file_path: Some(pending_path.to_string_lossy().into_owned()),
    };
    if let Ok(bytes) = serde_json::to_vec_pretty(&report) {
        let _ = fs::write(&pending_path, bytes);
        return Some(report);
    }
    None
}

/// Spawns the detached lightweight `--crash-watchdog <pid> <crash_dir>` child monitor process.
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub fn spawn_detached_crash_watchdog(crash_dir: &Path) {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let pid_str = std::process::id().to_string();
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--crash-watchdog")
        .arg(&pid_str)
        .arg(crash_dir.as_os_str())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        cmd.creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS);
    }
    let _ = cmd.spawn();
}

/// Entrypoint for `--crash-watchdog <parent_pid> <crash_dir>`: blocks until `<parent_pid>` exits,
/// checks if the exit was clean, and if not, writes `pending_<id>.json` and spawns `--crash-dialog`.
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub fn run_crash_watchdog_blocking(parent_pid: u32, crash_dir: &Path) {
    if parent_pid == 0 {
        return;
    }
    let exit_code = wait_for_parent_process(parent_pid);
    // Give any in-flight flush 60ms to finish closing descriptors
    std::thread::sleep(std::time::Duration::from_millis(60));

    let active_path = crash_dir.join(format!("active_{parent_pid}.json"));
    let panic_path = crash_dir.join(format!("crash_{parent_pid}.json"));
    let sig_path = crash_dir.join(format!("signal_{parent_pid}.txt"));

    let active_marker: Option<ActiveSessionMarker> = fs::read(&active_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
    let panic_rec: Option<CapturedPanicRecord> = fs::read(&panic_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
    let sig_raw: Option<String> = fs::read_to_string(&sig_path)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let _ = fs::remove_file(&active_path);
    let _ = fs::remove_file(&panic_path);
    let _ = fs::remove_file(&sig_path);

    // Clean shutdown: `mark_clean_process_exit` removed `active_<pid>.json`, and no panic/signal occurred!
    let is_fatal_exit_code = exit_code.is_some_and(|code| code != 0 && code != 1);
    if active_marker.is_none() && panic_rec.is_none() && sig_raw.is_none() && !is_fatal_exit_code {
        return;
    }

    // Even if `active_marker` remained (e.g. user clicked standard OS Close button without panic/signal
    // and process returned exit code 0 on Windows/Unix), treat exit_code == Some(0) with no panic/sig as clean!
    if panic_rec.is_none() && sig_raw.is_none() && exit_code == Some(0) {
        return;
    }

    let now = now_ms();
    let (product, app_version, started_ms, breadcrumbs) = match active_marker {
        Some(m) => (m.product, m.app_version, m.started_at_ms, m.breadcrumbs),
        None => (
            "kuku-remote".to_owned(),
            crate::app_display_version(),
            now,
            Vec::new(),
        ),
    };
    let uptime_secs = now.saturating_sub(started_ms) / 1000;

    let (crash_kind, signal_or_code, error_summary, location, backtrace_scrubbed) =
        if let Some(p) = panic_rec {
            (
                p.crash_kind,
                p.signal_or_code,
                p.error_summary,
                p.location,
                p.backtrace_scrubbed,
            )
        } else if let Some(sig) = sig_raw {
            let (head_code, loc, bt) = parse_native_signal_report(&sig);
            let is_win = cfg!(target_os = "windows");
            (
                if is_win { "win32_seh".into() } else { "native_signal".into() },
                Some(head_code.clone()),
                format!("Native fatal exception/signal caught by Crash Guardian ({head_code})"),
                loc,
                bt,
            )
        } else if let Some(code) = exit_code {
            let hex_u32 = code as u32;
            let code_desc = describe_abnormal_exit_code(hex_u32);
            (
                "abnormal_exit".into(),
                Some(code_desc.clone()),
                format!("Process terminated unexpectedly ({code_desc})"),
                None,
                None,
            )
        } else {
            (
                "abnormal_exit".into(),
                Some("unexpected_termination".into()),
                "Application exited abnormally without clean shutdown".into(),
                None,
                None,
            )
        };

    let report_id = random_report_id();
    let pending_path = crash_dir.join(format!("pending_{report_id}.json"));
    let pending = LocalCrashPendingReport {
        report_id,
        product,
        app_version,
        crash_kind,
        signal_or_code,
        error_summary,
        location,
        backtrace_scrubbed,
        uptime_secs,
        occurred_at_ms: now,
        breadcrumbs_scrubbed: breadcrumbs,
        env_preview: collect_local_environment_preview(),
        pending_file_path: Some(pending_path.to_string_lossy().into_owned()),
    };

    if let Ok(bytes) = serde_json::to_vec_pretty(&pending)
        && fs::write(&pending_path, bytes).is_ok()
            && let Ok(exe) = std::env::current_exe() {
                let mut dlg = std::process::Command::new(exe);
                dlg.arg("--crash-dialog")
                    .arg(pending_path.as_os_str())
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null());
                let _ = dlg.spawn();
            }
}

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
fn parse_native_signal_report(raw: &str) -> (String, Option<String>, Option<String>) {
    let mut lines = raw.lines().map(str::trim).filter(|l| !l.is_empty());
    let first = lines.next().unwrap_or(raw).trim();
    #[cfg(target_os = "windows")]
    let head = if let Some(hex) = first.strip_prefix("0x").or_else(|| first.strip_prefix("0X"))
        && let Ok(code) = u32::from_str_radix(hex, 16)
    {
        describe_abnormal_exit_code(code)
    } else {
        truncate_chars(&scrub_crash_text(first), 120)
    };
    #[cfg(not(target_os = "windows"))]
    let head = truncate_chars(&scrub_crash_text(first), 120);

    let mut loc: Option<String> = None;
    let mut detail_lines: Vec<String> = Vec::new();
    for line in lines {
        if let Some(rest) = line.strip_prefix("loc=") {
            let scrubbed = truncate_chars(&scrub_crash_text(rest.trim()), 256);
            if !scrubbed.is_empty() && loc.is_none() {
                loc = Some(scrubbed);
            }
        } else {
            let scrubbed = truncate_chars(&scrub_crash_text(line), 240);
            if !scrubbed.is_empty() {
                detail_lines.push(scrubbed);
            }
        }
    }
    let bt = if detail_lines.is_empty() {
        None
    } else {
        Some(truncate_chars(&detail_lines.join("\n"), MAX_BACKTRACE_CHARS))
    };
    (head, loc, bt)
}

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
fn describe_abnormal_exit_code(code: u32) -> String {
    match code {
        0xC000_0005 => "0xC0000005 (STATUS_ACCESS_VIOLATION)".into(),
        0xC000_00FD => "0xC00000FD (STATUS_STACK_OVERFLOW)".into(),
        0xC000_0374 => "0xC0000374 (STATUS_HEAP_CORRUPTION)".into(),
        0xC000_0409 => "0xC0000409 (STATUS_STACK_BUFFER_OVERRUN)".into(),
        0xC000_001D => "0xC000001D (STATUS_ILLEGAL_INSTRUCTION)".into(),
        0xE000_0008 => "0xE0000008 (OUT_OF_MEMORY)".into(),
        other if other >= 0x8000_0000 => format!("0x{other:08X}"),
        other => format!("exit_code={}", other as i32),
    }
}

/// Loads a specific pending crash file (passed via `--crash-dialog <path>`) or scans `<data_dir>/crash_guard/`
/// for any unsubmitted `pending_*.json` report (plus stale `crash_*.json` on mobile).
pub fn load_pending_crash_report(
    explicit_file: Option<&Path>,
    data_dir: &Path,
) -> Option<LocalCrashPendingReport> {
    if let Some(p) = explicit_file
        && let Ok(bytes) = fs::read(p)
            && let Ok(mut rep) = serde_json::from_slice::<LocalCrashPendingReport>(&bytes) {
                rep.pending_file_path = Some(p.to_string_lossy().into_owned());
                return Some(rep);
            }
    let crash_dir = data_dir.join("crash_guard");
    let entries = fs::read_dir(&crash_dir).ok()?;
    let mut newest: Option<(u64, PathBuf, LocalCrashPendingReport)> = None;
    let cur_pid = std::process::id();

    for entry in entries.flatten() {
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if fname.starts_with("pending_") && fname.ends_with(".json") {
            if let Ok(bytes) = fs::read(&path)
                && let Ok(mut rep) = serde_json::from_slice::<LocalCrashPendingReport>(&bytes) {
                    rep.pending_file_path = Some(path.to_string_lossy().into_owned());
                    if newest
                        .as_ref()
                        .is_none_or(|(ts, _, _)| rep.occurred_at_ms >= *ts)
                    {
                        newest = Some((rep.occurred_at_ms, path, rep));
                    }
                }
        } else if fname.starts_with("crash_") && fname.ends_with(".json") {
            // Mobile / unmonitored leftover panic file from a dead PID
            let pid_part = fname
                .trim_start_matches("crash_")
                .trim_end_matches(".json")
                .parse::<u32>()
                .unwrap_or(0);
            if pid_part != 0 && pid_part != cur_pid
                && let Ok(bytes) = fs::read(&path)
                    && let Ok(p) = serde_json::from_slice::<CapturedPanicRecord>(&bytes) {
                        let active_path = crash_dir.join(format!("active_{pid_part}.json"));
                        let active_marker: Option<ActiveSessionMarker> = fs::read(&active_path)
                            .ok()
                            .and_then(|b| serde_json::from_slice(&b).ok());
                        let (product, app_version, breadcrumbs_scrubbed) = match active_marker {
                            Some(m) => (m.product, m.app_version, m.breadcrumbs),
                            None => (
                                "kuku-remote".to_owned(),
                                crate::app_display_version(),
                                Vec::new(),
                            ),
                        };
                        let _ = fs::remove_file(&path);
                        let _ = fs::remove_file(&active_path);
                        let rep_id = random_report_id();
                        let pending_path = crash_dir.join(format!("pending_{rep_id}.json"));
                        let rep = LocalCrashPendingReport {
                            report_id: rep_id,
                            product,
                            app_version,
                            crash_kind: p.crash_kind,
                            signal_or_code: p.signal_or_code,
                            error_summary: p.error_summary,
                            location: p.location,
                            backtrace_scrubbed: p.backtrace_scrubbed,
                            uptime_secs: p.uptime_secs,
                            occurred_at_ms: p.occurred_at_ms,
                            breadcrumbs_scrubbed,
                            env_preview: collect_local_environment_preview(),
                            pending_file_path: Some(pending_path.to_string_lossy().into_owned()),
                        };
                        if let Ok(out) = serde_json::to_vec_pretty(&rep) {
                            let _ = fs::write(&pending_path, out);
                        }
                        return Some(rep);
                    }
        }
    }
    newest.map(|(_, _, r)| r)
}

/// Deletes a pending crash report file after user submits or dismisses it.
pub fn remove_pending_crash_report(report_id: &str, data_dir: &Path, explicit_path: Option<&Path>) {
    if let Some(p) = explicit_path {
        let _ = fs::remove_file(p);
    }
    let clean_id: String = report_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    if !clean_id.is_empty() {
        let p = data_dir
            .join("crash_guard")
            .join(format!("pending_{clean_id}.json"));
        let _ = fs::remove_file(p);
    }
}

#[cfg(all(unix, not(target_os = "android"), not(target_os = "ios"), not(target_env = "ohos")))]
unsafe fn install_posix_crash_handlers() {
    extern "C" fn posix_crash_handler(sig: libc::c_int) {
        unsafe {
            let desc: &[u8] = match sig {
                libc::SIGSEGV => b"SIGSEGV (11)\n",
                libc::SIGBUS => b"SIGBUS (10)\n",
                libc::SIGABRT => b"SIGABRT (6)\n",
                libc::SIGILL => b"SIGILL (4)\n",
                libc::SIGFPE => b"SIGFPE (8)\n",
                _ => b"FATAL_SIGNAL\n",
            };
            if POSIX_SIGNAL_PATH_LEN > 0 {
                let fd = libc::open(
                    std::ptr::addr_of!(POSIX_SIGNAL_FILE_PATH).cast::<libc::c_char>(),
                    libc::O_CREAT | libc::O_WRONLY | libc::O_TRUNC,
                    0o600,
                );
                if fd >= 0 {
                    let _ = libc::write(fd, desc.as_ptr().cast::<libc::c_void>(), desc.len());
                    let _ = libc::close(fd);
                }
            }
            libc::signal(sig, libc::SIG_DFL);
            libc::raise(sig);
        }
    }

    extern "C" fn posix_graceful_exit_handler(sig: libc::c_int) {
        unsafe {
            if POSIX_ACTIVE_PATH_LEN > 0 {
                let _ = libc::unlink(
                    std::ptr::addr_of!(POSIX_ACTIVE_FILE_PATH).cast::<libc::c_char>(),
                );
            }
            libc::signal(sig, libc::SIG_DFL);
            libc::raise(sig);
        }
    }

    for &sig in &[libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        unsafe {
            libc::signal(sig, posix_graceful_exit_handler as *const () as libc::sighandler_t);
        }
    }

    for &sig in &[
        libc::SIGSEGV,
        libc::SIGBUS,
        libc::SIGABRT,
        libc::SIGILL,
        libc::SIGFPE,
    ] {
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = posix_crash_handler as *const () as usize;
            libc::sigemptyset(&mut sa.sa_mask);
            sa.sa_flags = libc::SA_RESETHAND;
            let _ = libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
    }
}

#[cfg(all(unix, any(target_os = "macos", target_os = "linux")))]
fn wait_for_parent_process(parent_pid: u32) -> Option<i32> {
    let pid = parent_pid as libc::pid_t;
    loop {
        let rc = unsafe { libc::kill(pid, 0) };
        if rc != 0 {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err == libc::ESRCH {
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    None
}

const WIN_VEH_SUPPRESSION_SLOTS: usize = 16;

/// Lock-free, async-exception-safe table tracking Windows thread IDs currently inside a C
/// `__try / __except` SEH trampoline (e.g. `nvenc_seh.c`).
///
/// First-chance `AddVectoredExceptionHandler` (`veh_crash_filter`) runs *before* frame-based
/// `__try / __except`. Checking this zero-allocation atomic table prevents caught driver SEH
/// faults from writing stale crash-signal files onto disk while leaving `SetUnhandledExceptionFilter`
/// completely intact for genuine unhandled crashes (`crash_03befead`).
struct VehSuppressionTable {
    slots: [std::sync::atomic::AtomicU32; WIN_VEH_SUPPRESSION_SLOTS],
    overflow: std::sync::atomic::AtomicU32,
}

impl VehSuppressionTable {
    const fn new() -> Self {
        Self {
            slots: [const { std::sync::atomic::AtomicU32::new(0) }; WIN_VEH_SUPPRESSION_SLOTS],
            overflow: std::sync::atomic::AtomicU32::new(0),
        }
    }

    #[allow(dead_code)]
    fn enter_tid(&self, tid: u32) -> Option<usize> {
        use std::sync::atomic::Ordering;
        if tid == 0 {
            return None;
        }
        for (idx, slot) in self.slots.iter().enumerate() {
            if slot
                .compare_exchange(0, tid, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                return Some(idx);
            }
        }
        self.overflow.fetch_add(1, Ordering::AcqRel);
        Some(usize::MAX)
    }

    fn leave(&self, token: Option<usize>) {
        use std::sync::atomic::Ordering;
        match token {
            Some(usize::MAX) => {
                let mut cur = self.overflow.load(Ordering::Acquire);
                while let Err(next) = self.overflow.compare_exchange_weak(
                    cur,
                    cur.saturating_sub(1),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    cur = next;
                }
            }
            Some(idx) if idx < WIN_VEH_SUPPRESSION_SLOTS => {
                self.slots[idx].store(0, Ordering::Release);
            }
            _ => {}
        }
    }

    #[allow(dead_code)]
    fn is_suppressed(&self, tid: u32) -> bool {
        use std::sync::atomic::Ordering;
        if tid == 0 {
            return false;
        }
        if self.overflow.load(Ordering::Acquire) > 0 {
            return true;
        }
        self.slots
            .iter()
            .any(|slot| slot.load(Ordering::Acquire) == tid)
    }
}

static WIN_VEH_SUPPRESSION: VehSuppressionTable = VehSuppressionTable::new();

/// RAII guard suppressing first-chance Windows VEH crash-file writes on the current thread while
/// executing inside a guarded C `__try / __except` trampoline.
///
/// `!Send` by construction so the slot is always released on the same OS thread that acquired it.
pub struct WinSehCrashSuppressionGuard {
    token: Option<usize>,
    _not_send: core::marker::PhantomData<*mut ()>,
}

impl Drop for WinSehCrashSuppressionGuard {
    fn drop(&mut self) {
        WIN_VEH_SUPPRESSION.leave(self.token.take());
    }
}

/// Suppresses first-chance `veh_crash_filter` signal-file emission on the current thread for the
/// lifetime of the returned guard. No-op on non-Windows platforms.
#[inline]
pub fn enter_win_seh_suppression() -> WinSehCrashSuppressionGuard {
    #[cfg(target_os = "windows")]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetCurrentThreadId() -> u32;
        }
        let tid = unsafe { GetCurrentThreadId() };
        WinSehCrashSuppressionGuard {
            token: WIN_VEH_SUPPRESSION.enter_tid(tid),
            _not_send: core::marker::PhantomData,
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        WinSehCrashSuppressionGuard {
            token: None,
            _not_send: core::marker::PhantomData,
        }
    }
}

#[cfg(target_os = "windows")]
unsafe fn install_windows_seh_filter() {
    use core::sync::atomic::{AtomicBool, Ordering};

    #[repr(C)]
    struct ExceptionRecord {
        exception_code: u32,
        exception_flags: u32,
        exception_record: *mut ExceptionRecord,
        exception_address: *mut core::ffi::c_void,
        number_parameters: u32,
        exception_information: [usize; 15],
    }
    #[repr(C)]
    struct ExceptionPointers {
        exception_record: *mut ExceptionRecord,
        context_record: *mut core::ffi::c_void,
    }
    type ExceptionFilter = unsafe extern "system" fn(*const ExceptionPointers) -> i32;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetUnhandledExceptionFilter(filter: Option<ExceptionFilter>) -> Option<ExceptionFilter>;
        fn AddVectoredExceptionHandler(
            first: u32,
            handler: Option<ExceptionFilter>,
        ) -> *mut core::ffi::c_void;
        fn GetCurrentThreadId() -> u32;
        fn GetModuleHandleExW(
            dw_flags: u32,
            lp_module_name: *const core::ffi::c_void,
            ph_module: *mut isize,
        ) -> i32;
        fn GetModuleFileNameW(h_module: isize, lp_filename: *mut u16, n_size: u32) -> u32;
        fn RtlCaptureStackBackTrace(
            frames_to_skip: u32,
            frames_to_capture: u32,
            back_trace: *mut *mut core::ffi::c_void,
            back_trace_hash: *mut u32,
        ) -> u16;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const core::ffi::c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: isize,
        ) -> isize;
        fn WriteFile(
            h_file: isize,
            lp_buffer: *const u8,
            n_number_of_bytes_to_write: u32,
            lp_number_of_bytes_written: *mut u32,
            lp_overlapped: *mut core::ffi::c_void,
        ) -> i32;
        fn CloseHandle(h_object: isize) -> i32;
    }

    struct StackBuf {
        buf: [u8; 2048],
        len: usize,
    }

    impl StackBuf {
        fn new() -> Self {
            Self {
                buf: [0u8; 2048],
                len: 0,
            }
        }

        fn push_bytes(&mut self, bytes: &[u8]) {
            let avail = self.buf.len().saturating_sub(self.len);
            let n = bytes.len().min(avail);
            if n > 0 {
                self.buf[self.len..self.len + n].copy_from_slice(&bytes[..n]);
                self.len += n;
            }
        }

        fn push_hex_u32(&mut self, v: u32) {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            self.push_bytes(b"0x");
            for i in 0..8 {
                let nib = ((v >> (28 - i * 4)) & 0xF) as usize;
                self.push_bytes(&[HEX[nib]]);
            }
        }

        fn push_hex_usize(&mut self, v: usize) {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            self.push_bytes(b"0x");
            let bits = core::mem::size_of::<usize>() * 8;
            let nibs = bits / 4;
            let mut started = false;
            for i in 0..nibs {
                let shift = bits - 4 - i * 4;
                let nib = (v >> shift) & 0xF;
                if nib != 0 || started || i == nibs - 1 {
                    started = true;
                    self.push_bytes(&[HEX[nib]]);
                }
            }
        }

        fn push_dec_u32(&mut self, mut v: u32) {
            let mut tmp = [0u8; 10];
            let mut idx = tmp.len();
            if v == 0 {
                self.push_bytes(b"0");
                return;
            }
            while v > 0 && idx > 0 {
                idx -= 1;
                tmp[idx] = b'0' + (v % 10) as u8;
                v /= 10;
            }
            self.push_bytes(&tmp[idx..]);
        }

        unsafe fn push_module_rva(&mut self, addr: usize) {
            const GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT: u32 = 0x0000_0002;
            const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: u32 = 0x0000_0004;
            if addr == 0 {
                self.push_bytes(b"null");
                return;
            }
            let mut h_mod: isize = 0;
            let ok = unsafe {
                GetModuleHandleExW(
                    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                        | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                    addr as *const core::ffi::c_void,
                    &mut h_mod,
                )
            };
            if ok != 0 && h_mod != 0 {
                let mut wpath = [0u16; 260];
                let n = unsafe { GetModuleFileNameW(h_mod, wpath.as_mut_ptr(), wpath.len() as u32) }
                    as usize;
                let slice = &wpath[..n.min(wpath.len())];
                let start = slice
                    .iter()
                    .rposition(|&c| c == b'\\' as u16 || c == b'/' as u16)
                    .map(|p| p + 1)
                    .unwrap_or(0);
                if start < slice.len() {
                    for &wc in &slice[start..] {
                        let b = if (0x20..=0x7E).contains(&wc) {
                            wc as u8
                        } else {
                            b'?'
                        };
                        self.push_bytes(&[b]);
                    }
                } else {
                    self.push_bytes(b"mod");
                }
                self.push_bytes(b"+");
                self.push_hex_usize(addr.saturating_sub(h_mod as usize));
            } else {
                self.push_bytes(b"unmapped@");
                self.push_hex_usize(addr);
            }
        }
    }

    static WIN_EXCEPTION_WRITING: AtomicBool = AtomicBool::new(false);

    unsafe fn write_win_exception_report(info: *const ExceptionPointers) {
        const GENERIC_WRITE: u32 = 0x4000_0000;
        const CREATE_ALWAYS: u32 = 2;
        const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
        const INVALID_HANDLE_VALUE: isize = -1;

        if WIN_EXCEPTION_WRITING.swap(true, Ordering::AcqRel) {
            return;
        }
        let (code, addr) = unsafe {
            if !info.is_null() && !(*info).exception_record.is_null() {
                let rec = &*(*info).exception_record;
                (rec.exception_code, rec.exception_address as usize)
            } else {
                (0xFFFF_FFFF, 0usize)
            }
        };

        let mut sb = StackBuf::new();
        sb.push_hex_u32(code);
        sb.push_bytes(b"\r\nloc=");
        unsafe { sb.push_module_rva(addr) };
        sb.push_bytes(b"\r\ntid=");
        sb.push_dec_u32(unsafe { GetCurrentThreadId() });
        sb.push_bytes(b"\r\naddr=");
        sb.push_hex_usize(addr);
        sb.push_bytes(b" (");
        unsafe { sb.push_module_rva(addr) };
        sb.push_bytes(b")\r\n");

        let mut frames = [core::ptr::null_mut(); 16];
        let captured =
            unsafe { RtlCaptureStackBackTrace(0, frames.len() as u32, frames.as_mut_ptr(), core::ptr::null_mut()) }
                as usize;
        for (idx, frame_ptr) in frames[..captured.min(frames.len())].iter().enumerate() {
            sb.push_bytes(b"frame[");
            sb.push_dec_u32(idx as u32);
            sb.push_bytes(b"]=");
            unsafe { sb.push_module_rva(*frame_ptr as usize) };
            sb.push_bytes(b"\r\n");
        }

        let path_ptr = std::ptr::addr_of!(WIN_SIGNAL_FILE_PATH_W).cast::<u16>();
        unsafe {
            if *path_ptr != 0 {
                let h = CreateFileW(
                    path_ptr,
                    GENERIC_WRITE,
                    0,
                    core::ptr::null(),
                    CREATE_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL,
                    0,
                );
                if h != INVALID_HANDLE_VALUE && h != 0 {
                    let mut written = 0u32;
                    let _ = WriteFile(
                        h,
                        sb.buf.as_ptr(),
                        sb.len as u32,
                        &mut written,
                        core::ptr::null_mut(),
                    );
                    let _ = CloseHandle(h);
                }
            }
        }
        WIN_EXCEPTION_WRITING.store(false, Ordering::Release);
    }

    unsafe extern "system" fn veh_crash_filter(info: *const ExceptionPointers) -> i32 {
        const EXCEPTION_CONTINUE_SEARCH: i32 = 0;
        if WIN_VEH_SUPPRESSION.is_suppressed(unsafe { GetCurrentThreadId() }) {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        let code = unsafe {
            if !info.is_null() && !(*info).exception_record.is_null() {
                (*(*info).exception_record).exception_code
            } else {
                0
            }
        };
        if matches!(
            code,
            0xC000_0374 | 0xC000_0005 | 0xC000_0409 | 0xC000_00FD | 0xC000_001D
        ) {
            unsafe { write_win_exception_report(info) };
        }
        EXCEPTION_CONTINUE_SEARCH
    }

    unsafe extern "system" fn seh_crash_filter(info: *const ExceptionPointers) -> i32 {
        const EXCEPTION_CONTINUE_SEARCH: i32 = 0;
        unsafe { write_win_exception_report(info) };
        EXCEPTION_CONTINUE_SEARCH
    }

    unsafe {
        let _ = AddVectoredExceptionHandler(1, Some(veh_crash_filter));
        let _ = SetUnhandledExceptionFilter(Some(seh_crash_filter));
    }
}

#[cfg(target_os = "windows")]
fn wait_for_parent_process(parent_pid: u32) -> Option<i32> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32) -> isize;
        fn WaitForSingleObject(h_handle: isize, dw_milliseconds: u32) -> u32;
        fn GetExitCodeProcess(h_process: isize, lp_exit_code: *mut u32) -> i32;
        fn CloseHandle(h_object: isize) -> i32;
    }
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x0000_1000;
    const INFINITE: u32 = 0xFFFF_FFFF;

    unsafe {
        let h = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, 0, parent_pid);
        if h == 0 {
            return None;
        }
        let _ = WaitForSingleObject(h, INFINITE);
        let mut exit_code = 0u32;
        let ok = GetExitCodeProcess(h, &mut exit_code);
        let _ = CloseHandle(h);
        if ok != 0 {
            Some(exit_code as i32)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_user_paths_emails_ips_and_strips_unconsented_fields() {
        let dirty = "panicked at C:\\Users\\Alice\\AppData\\Local\\kuku.rs:42 connecting to 192.168.31.88:17582 for alice@example.com with Bearer eyJhbGciOi";
        let clean = scrub_crash_text(dirty);
        assert!(!clean.contains("Alice"), "clean={clean}");
        assert!(clean.contains("C:\\Users\\<USER>"), "clean={clean}");
        assert!(!clean.contains("192.168.31.88"), "clean={clean}");
        assert!(clean.contains("<IPV4>"), "clean={clean}");
        assert!(!clean.contains("alice@example.com"), "clean={clean}");
        assert!(clean.contains("<EMAIL>"), "clean={clean}");
        assert!(!clean.contains("eyJhbGciOi"), "clean={clean}");

        let req = AnonymousCrashReportRequest {
            product: "kukuvm".into(),
            app_version: "0.1.8.0022".into(),
            crash_kind: "win32_seh".into(),
            signal_or_code: Some("0xC0000005".into()),
            error_summary: dirty.into(),
            location: Some("/Users/alice/project/src/main.rs:10:5".into()),
            backtrace: None,
            uptime_secs: 3,
            occurred_at_ms: 1700000000000,
            consented_fields: vec![], // User opted out of ALL optional fields!
            environment: Some(CrashEnvironmentMetadata {
                os_platform: "windows".into(),
                os_version: "Windows 11".into(),
                cpu_arch: "x86_64".into(),
                cpu_brand: Some("Intel".into()),
                memory_gb: Some(32),
                gpu_or_renderer: None,
                locale: Some("zh-CN".into()),
            }),
            breadcrumbs: vec!["step 1".into()],
            user_note: Some("secret note".into()),
        }
        .into_sanitized();

        assert!(req.environment.is_none(), "environment must be stripped when not consented");
        assert!(req.breadcrumbs.is_empty(), "breadcrumbs must be stripped when not consented");
        assert!(req.user_note.is_none(), "user_note must be stripped when not consented");
        assert!(req.location.as_deref().unwrap().contains("/Users/<USER>"));
    }

    #[test]
    fn scrubs_bracketed_and_unbracketed_ipv6_while_keeping_loopback_and_rust_symbols() {
        let dirty = "connect failed udp://[2408:8220:4a11:12::88]:17582 ula=[\"[fdeb:9669:b057:0:103f:4d93:4808:7f81]:17582\"] ll=[fe80::1%en0]:17582 raw=240e:390:1234::1 mapped=[::ffff:192.168.31.88]:17582 lo=[::1]:17582 unspec=:: lo_map=[::ffff:127.0.0.1]:17582 sym=std::panicking::begin_panic hex_mod=cafe::beef at=2026-12-13T01:39:47.056+08:00";
        let clean = scrub_crash_text(dirty);
        assert!(clean.contains("udp://[<IPV6>]:17582"), "clean={clean}");
        assert!(clean.contains("ula=[\"[<IPV6>]:17582\"]"), "clean={clean}");
        assert!(clean.contains("ll=[<IPV6>]:17582"), "clean={clean}");
        assert!(clean.contains("raw=<IPV6>"), "clean={clean}");
        assert!(clean.contains("mapped=[<IPV6>]:17582"), "clean={clean}");
        assert!(clean.contains("lo=[::1]:17582"), "clean={clean}");
        assert!(clean.contains("unspec=::"), "clean={clean}");
        assert!(clean.contains("lo_map=[::ffff:127.0.0.1]:17582"), "clean={clean}");
        assert!(clean.contains("sym=std::panicking::begin_panic"), "clean={clean}");
        assert!(clean.contains("hex_mod=cafe::beef"), "clean={clean}");
        assert!(clean.contains("at=2026-12-13T01:39:47.056+08:00"), "clean={clean}");
        assert!(!clean.contains("2408:8220"), "clean={clean}");
        assert!(!clean.contains("fdeb:9669"), "clean={clean}");
        assert!(!clean.contains("240e:390"), "clean={clean}");
    }

    #[test]
    fn load_pending_crash_report_preserves_active_marker_product_and_breadcrumbs() {
        let tmp = std::env::temp_dir().join(format!(
            "kuku-crash-fallback-test-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let crash_dir = tmp.join("crash_guard");
        fs::create_dir_all(&crash_dir).unwrap();

        let dead_pid = 999_999u32;
        let marker = ActiveSessionMarker {
            pid: dead_pid,
            product: "kukuvm".into(),
            app_version: "0.1.8.0022".into(),
            started_at_ms: 1_700_000_000_000,
            breadcrumbs: vec!["[+2s] vm_boot:api34".into()],
        };
        let panic_rec = CapturedPanicRecord {
            crash_kind: "rust_panic".into(),
            signal_or_code: Some("panic!".into()),
            error_summary: "simulated mobile/fallback crash".into(),
            location: Some("src/lib.rs:42:5".into()),
            backtrace_scrubbed: None,
            uptime_secs: 12,
            occurred_at_ms: 1_700_000_012_000,
        };
        fs::write(
            crash_dir.join(format!("active_{dead_pid}.json")),
            serde_json::to_vec(&marker).unwrap(),
        )
        .unwrap();
        fs::write(
            crash_dir.join(format!("crash_{dead_pid}.json")),
            serde_json::to_vec(&panic_rec).unwrap(),
        )
        .unwrap();

        let recovered = load_pending_crash_report(None, &tmp).expect("should recover crash");
        assert_eq!(recovered.product, "kukuvm");
        assert_eq!(recovered.app_version, "0.1.8.0022");
        assert_eq!(
            recovered.breadcrumbs_scrubbed,
            vec!["[+2s] vm_boot:api34".to_owned()]
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn preserves_four_segment_versions_while_masking_real_ipv4s() {
        let dirty = "app 0.1.9.001 version=0.1.9.100 192.168.1.10 27.37.1.2 127.0.0.1";
        let clean = scrub_crash_text(dirty);
        assert!(clean.contains("0.1.9.001"), "clean={clean}");
        assert!(clean.contains("version=0.1.9.100"), "clean={clean}");
        assert!(clean.contains("127.0.0.1"), "clean={clean}");
        assert!(!clean.contains("192.168.1.10"), "clean={clean}");
        assert!(!clean.contains("27.37.1.2"), "clean={clean}");

        let clean_ip_tokens = scrub_crash_text("connecting 192.168.1.10:8080 and 27.37.1.2 failed");
        assert!(clean_ip_tokens.contains("<IPV4>:8080"), "clean={clean_ip_tokens}");
        assert!(clean_ip_tokens.contains("and <IPV4> failed"), "clean={clean_ip_tokens}");

        let req = AnonymousCrashReportRequest {
            product: "kuku-remote".into(),
            app_version: " 0.1.9.100-rc.1+build ".into(),
            crash_kind: "rust_panic".into(),
            signal_or_code: None,
            error_summary: "panic at 0.1.9.001 while reaching 27.37.1.2".into(),
            location: None,
            backtrace: None,
            uptime_secs: 1,
            occurred_at_ms: 1_700_000_000_000,
            consented_fields: vec![],
            environment: None,
            breadcrumbs: vec![],
            user_note: None,
        }
        .into_sanitized();
        assert_eq!(req.app_version, "0.1.9.100-rc.1+build");
        assert!(req.error_summary.contains("0.1.9.001"));
        assert!(!req.error_summary.contains("27.37.1.2"));
    }

    #[test]
    fn scrubs_multiple_home_paths_and_bearer_tokens_on_same_line() {
        let dirty = "cp /Users/alice/a /Users/bob/b && mv /home/carol/c /home/<USER>/d /home/dave/e auth=Bearer tok1 bearer tok2";
        let clean = scrub_crash_text(dirty);
        assert_eq!(
            clean,
            "cp /Users/<USER>/a /Users/<USER>/b && mv /home/<USER>/c /home/<USER>/d /home/<USER>/e auth=Bearer <REDACTED> bearer <REDACTED>"
        );
    }

    #[test]
    fn win_veh_suppression_table_supports_reentrancy_isolation_and_overflow() {
        let table = VehSuppressionTable::new();
        assert!(!table.is_suppressed(0));
        assert!(!table.is_suppressed(1001));
        assert_eq!(table.enter_tid(0), None);

        // Thread 1001 enters twice (re-entrant) while thread 2002 stays unsuppressed.
        let g1 = table.enter_tid(1001);
        let g2 = table.enter_tid(1001);
        assert!(table.is_suppressed(1001));
        assert!(!table.is_suppressed(2002));

        // Leaving once must keep thread 1001 suppressed until the outer guard leaves.
        table.leave(g2);
        assert!(table.is_suppressed(1001));
        table.leave(g1);
        assert!(!table.is_suppressed(1001));

        // Fill all 16 fixed slots + 2 overflow guards and verify full cleanup.
        let mut guards = Vec::new();
        for tid in 1..=(WIN_VEH_SUPPRESSION_SLOTS as u32 + 2) {
            guards.push(table.enter_tid(tid));
        }
        assert!(table.is_suppressed(9999)); // overflow active
        for g in guards {
            table.leave(g);
        }
        assert!(!table.is_suppressed(9999));
        assert!(!table.is_suppressed(1));

        // Public RAII guard drops cleanly on all platforms.
        let _raii = enter_win_seh_suppression();

        // First-chance `veh_crash_filter` must check `WIN_VEH_SUPPRESSION` while unhandled
        // `seh_crash_filter` (`SetUnhandledExceptionFilter`) must never be suppressed.
        let crash_rs = include_str!("crash.rs");
        let veh_fn = crash_rs
            .split_once("unsafe extern \"system\" fn veh_crash_filter(")
            .expect("veh_crash_filter")
            .1
            .split_once("unsafe extern \"system\" fn seh_crash_filter(")
            .expect("seh_crash_filter");
        assert!(veh_fn.0.contains("WIN_VEH_SUPPRESSION.is_suppressed("));
        let seh_fn = veh_fn
            .1
            .split_once("SetUnhandledExceptionFilter")
            .expect("SetUnhandledExceptionFilter")
            .0;
        assert!(!seh_fn.contains("WIN_VEH_SUPPRESSION"));
    }
}
