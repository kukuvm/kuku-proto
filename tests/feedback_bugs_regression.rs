//! Regression tests for `kuku-proto` covering Signaling Server feedback & crash telemetry:
//! - `BUG-D10-01`: Chinese / Emoji / multi-byte UTF-8 diagnostic & crash scrubbing across arbitrary
//!   truncation lengths `0..=512` (zero UTF-8 char-boundary panic).
//! - `BUG-D04-01` / `BUG-D04-02` / `BUG-D04-03`: System shortcut chords (`Win+R`, `Alt+Tab`,
//!   `Alt+Space`, `F7`, `Cmd+Arrow`) parse consistently with valid HID usages.
//! - `BUG-D09-02`: `OP_INPUT_GAMEPAD` wire encode/decode roundtrip contract.
//! - `BUG-CR-05` / `BUG-CR-06` / `BUG-CR-17` / `BUG-CR-19` / `BUG-CR-20`: GPU encoder DLL crash
//!   fingerprinting (`nvEncodeAPI64.dll`, `amdh264enc64.dll`, `IntelControlLib.dll`), `SIGSEGV`
//!   breadcrumb preservation, and clean-exit vs abnormal-exit guardrails.

use kuku_proto::crash::{
    AnonymousCrashReportRequest, CapturedPanicRecord, compute_crash_fingerprint,
    load_pending_crash_report, scrub_crash_text, write_panic_record_preserving_first,
};
use kuku_proto::diag::{scrub_diagnostic_local_text, scrub_diagnostic_upload_text};
use kuku_proto::key_chord::{
    HID_MOD_LALT, HID_MOD_LMETA, ParsedKeyAction, parse_key_chord,
};
use kuku_proto::wire::{KrpInputPacket, OP_INPUT_GAMEPAD};
use kuku_proto::{InputCapabilities, KrpExtBag, KrpRpcMessage, KrpRpcRequest};

#[test]
fn bug_d10_01_utf8_chinese_and_emoji_scrubbing_never_panics_at_any_length() {
    let corpus = [
        "麒麟ARM统信UOS桌面连接192.168.10.22:17582失败🔥🚀🎯权限未开启（/home/麒麟用户/测试）",
        "主控端切换分辨率3840×2160→1920×1080版本0.1.9.051 Bearer secret_中文_token_123456",
        "中文前缀2408:8220:4a11:12::88中文后缀😀😃😄😁😆😅😂🤣",
        "纯中文日志没有任何ASCII字符：正在建立加密远控通道，等待首帧关键帧返回……",
    ];

    for sample in corpus {
        let chars: Vec<char> = sample.chars().collect();
        for len in 0..=chars.len().min(512) {
            let prefix: String = chars[..len].iter().collect();
            let local = scrub_diagnostic_local_text(&prefix);
            let upload = scrub_diagnostic_upload_text(&prefix);
            let crash = scrub_crash_text(&prefix);
            // All outputs must be valid UTF-8 strings and preserve length sanity.
            assert!(local.is_char_boundary(local.len()));
            assert!(upload.is_char_boundary(upload.len()));
            assert!(crash.is_char_boundary(crash.len()));
        }
    }

    // Verify PII scrubbing still works when surrounded by Chinese characters with no ASCII spaces.
    let scrubbed = scrub_diagnostic_upload_text("连接地址192.168.88.99:17582超时，用户/home/zhangsan/doc");
    assert!(!scrubbed.contains("192.168.88.99"), "IPv4 must be masked: {scrubbed}");
    assert!(!scrubbed.contains("zhangsan"), "username must be masked: {scrubbed}");
    assert!(scrubbed.contains("连接地址"), "Chinese context preserved: {scrubbed}");
}

#[test]
fn bug_d04_01_02_03_system_shortcuts_and_macos_cmd_arrows_parse_to_exact_hid() {
    // Windows system shortcuts that historically leaked: Win+R, Alt+Tab, Alt+Space, F7
    let win_r = parse_key_chord("win+r", &[]).expect("win+r");
    assert_eq!(
        win_r,
        ParsedKeyAction::HidChord {
            modifiers: HID_MOD_LMETA,
            usb_hid_usage: 0x15, // 'r'
            canonical: "meta+r".into(),
        }
    );

    let alt_tab = parse_key_chord("alt+tab", &[]).expect("alt+tab");
    assert_eq!(
        alt_tab,
        ParsedKeyAction::HidChord {
            modifiers: HID_MOD_LALT,
            usb_hid_usage: 0x2B, // Tab
            canonical: "alt+tab".into(),
        }
    );

    let alt_space = parse_key_chord("alt+space", &[]).expect("alt+space");
    assert_eq!(
        alt_space,
        ParsedKeyAction::HidChord {
            modifiers: HID_MOD_LALT,
            usb_hid_usage: 0x2C, // Space
            canonical: "alt+space".into(),
        }
    );

    let f7 = parse_key_chord("f7", &[]).expect("f7");
    assert_eq!(
        f7,
        ParsedKeyAction::HidChord {
            modifiers: 0,
            usb_hid_usage: 0x40, // F7
            canonical: "f7".into(),
        }
    );

    // BUG-D04-03: macOS Command+Arrow shortcuts must map cleanly to Meta + HID Arrow usages.
    for (chord, expected_usage) in [
        ("cmd+left", 0x50u16),
        ("cmd+right", 0x4Fu16),
        ("cmd+up", 0x52u16),
        ("cmd+down", 0x51u16),
    ] {
        let parsed = parse_key_chord(chord, &[]).unwrap_or_else(|e| panic!("{chord}: {e}"));
        match parsed {
            ParsedKeyAction::HidChord {
                modifiers,
                usb_hid_usage,
                ..
            } => {
                assert_eq!(modifiers, HID_MOD_LMETA, "{chord} must carry LMETA modifier");
                assert_eq!(usb_hid_usage, expected_usage, "{chord} HID usage mismatch");
            }
            other => panic!("expected HidChord for {chord}, got {other:?}"),
        }
    }
}

#[test]
fn bug_d09_02_gamepad_wire_packet_roundtrips_all_axes_and_triggers() {
    let pkt = KrpInputPacket::Gamepad {
        buttons: 0xA55A_1234,
        lx: -32768,
        ly: 32767,
        rx: -1234,
        ry: 5678,
        lt: 65535,
        rt: 1024,
    };
    let encoded = pkt.encode();
    assert_eq!(encoded[0], OP_INPUT_GAMEPAD);
    let decoded = KrpInputPacket::decode(&encoded).expect("decode gamepad packet");
    assert_eq!(decoded, pkt);

    // Legacy `InputCapabilities` JSON without `virtual_gamepad_slots` / `gamepad_backend` must
    // deserialize cleanly, while modern hosts explicitly advertise driver readiness (`BUG-D09-02`).
    let legacy: InputCapabilities = serde_json::from_value(serde_json::json!({
        "multitouch_slots": 0,
        "hid_keyboard": true,
        "gamepad": false,
        "relative_mouse": true,
        "cursor_shape_sync": true
    }))
    .expect("legacy InputCapabilities decode");
    assert_eq!(legacy.virtual_gamepad_slots, 0);
    assert_eq!(legacy.gamepad_backend, None);

    let vigem_missing = InputCapabilities {
        multitouch_slots: 0,
        hid_keyboard: true,
        gamepad: false,
        relative_mouse: true,
        cursor_shape_sync: true,
        trackpad_gestures: true,
        virtual_gamepad_slots: 0,
        gamepad_backend: Some("vigem_missing".to_owned()),
        ext: KrpExtBag::new(),
    };
    let roundtrip: InputCapabilities =
        serde_json::from_str(&serde_json::to_string(&vigem_missing).unwrap()).unwrap();
    assert_eq!(roundtrip, vigem_missing);

    let prompt_req = KrpRpcRequest::PromptGamepadDriverInstall {
        controller_name: Some("Xbox Wireless Controller".to_owned()),
    };
    let prompt_req_rt: KrpRpcRequest =
        serde_json::from_str(&serde_json::to_string(&prompt_req).unwrap()).unwrap();
    match prompt_req_rt {
        KrpRpcRequest::PromptGamepadDriverInstall { controller_name } => {
            assert_eq!(controller_name.as_deref(), Some("Xbox Wireless Controller"));
        }
        other => panic!("unexpected rpc variant: {other:?}"),
    }
    let prompt_res = KrpRpcMessage::GamepadDriverInstallPromptResult {
        status: "prompted".to_owned(),
        driver_ready: false,
        backend: "vigem_missing".to_owned(),
        detail: "prompt shown".to_owned(),
    };
    let prompt_res_rt: KrpRpcMessage =
        serde_json::from_str(&serde_json::to_string(&prompt_res).unwrap()).unwrap();
    match prompt_res_rt {
        KrpRpcMessage::GamepadDriverInstallPromptResult {
            status,
            driver_ready,
            backend,
            ..
        } => {
            assert_eq!(status, "prompted");
            assert!(!driver_ready);
            assert_eq!(backend, "vigem_missing");
        }
        other => panic!("unexpected rpc reply variant: {other:?}"),
    }
}

#[test]
fn bug_cr_05_06_17_19_20_gpu_driver_seh_and_sigsegv_fingerprints_and_clean_exit_guard() {
    // Distinct GPU encoder driver SEH crashes must produce stable, distinct fingerprints.
    let fp_nvenc = compute_crash_fingerprint(
        "kuku-remote",
        "native_seh",
        Some("0xC0000005"),
        Some("nvEncodeAPI64.dll+0x2C8FA"),
        "access violation in nvenc",
    );
    let fp_amf = compute_crash_fingerprint(
        "kuku-remote",
        "native_seh",
        Some("0xC0000005"),
        Some("amdh264enc64.dll+0xCCAA4"),
        "access violation in amf",
    );
    let fp_intel = compute_crash_fingerprint(
        "kuku-remote",
        "native_seh",
        Some("0xC0000005"),
        Some("IntelControlLib.dll+0x65E6"),
        "access violation in intel igpu",
    );
    let fp_sigsegv = compute_crash_fingerprint(
        "kuku-remote",
        "native_signal",
        Some("SIGSEGV"),
        Some("macos_capture.m:stream_stop"),
        "segmentation fault on disconnect",
    );

    assert_ne!(fp_nvenc, fp_amf);
    assert_ne!(fp_nvenc, fp_intel);
    assert_ne!(fp_amf, fp_intel);
    assert_ne!(fp_nvenc, fp_sigsegv);

    // Sanitizing a SIGSEGV crash report preserves breadcrumbs & scrubs PII when consented.
    let req = AnonymousCrashReportRequest {
        product: "kuku-remote".into(),
        app_version: "0.1.9.051".into(),
        crash_kind: "native_signal".into(),
        signal_or_code: Some("SIGSEGV".into()),
        error_summary: "SIGSEGV at /Users/alice/app during disconnect from 192.168.1.9".into(),
        location: Some("h264_vt.rs:1024".into()),
        backtrace: Some("frame0: /Users/alice/bin".into()),
        uptime_secs: 42,
        occurred_at_ms: 1_766_880_000_000,
        consented_fields: vec!["breadcrumbs".into()],
        environment: None,
        breadcrumbs: vec![
            "boot_phase:ready".into(),
            "session_disconnect peer 192.168.1.9".into(),
        ],
        user_note: None,
    }
    .into_sanitized();

    assert!(!req.error_summary.contains("alice"));
    assert!(!req.error_summary.contains("192.168.1.9"));
    assert_eq!(req.breadcrumbs.len(), 2);
    assert!(!req.breadcrumbs[1].contains("192.168.1.9"));

    // Clean exit marker: empty crash_guard directory yields None (no false abnormal_exit).
    let tmp = std::env::temp_dir().join(format!(
        "kuku-proto-clean-exit-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("crash_guard")).unwrap();
    assert!(
        load_pending_crash_report(None, &tmp).is_none(),
        "clean crash_guard directory must never fabricate an abnormal_exit report"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn bug_cr_11_first_panic_record_is_preserved_when_secondary_panic_fires() {
    let tmp = std::env::temp_dir().join(format!(
        "kuku-proto-first-panic-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    let crash_dir = tmp.join("crash_guard");
    std::fs::create_dir_all(&crash_dir).unwrap();

    // Use a dead PID distinct from our current PID so `load_pending_crash_report` also recovers it.
    let dead_pid = std::process::id().wrapping_add(50_000).max(1);
    let panic_path = crash_dir.join(format!("crash_{dead_pid}.json"));

    let first_panic = CapturedPanicRecord {
        crash_kind: "rust_panic".into(),
        signal_or_code: Some("panic!".into()),
        error_summary: "root cause panic inside nested callback".into(),
        location: Some("kuku-remote/src-tauri/src/commands.rs:12890:9".into()),
        backtrace_scrubbed: Some("frame0: root_cause_fn\nframe1: caller_fn".into()),
        uptime_secs: 15,
        occurred_at_ms: 1_766_900_000_000,
    };
    let secondary_panic = CapturedPanicRecord {
        crash_kind: "rust_panic".into(),
        signal_or_code: Some("panic!".into()),
        error_summary: "AppState previously failed a state transition".into(),
        location: Some("tao-0.37.3/src/platform_impl/ios/app_state.rs:181:15".into()),
        backtrace_scrubbed: Some("frame0: tao::app_state::handle_wakeup_transition".into()),
        uptime_secs: 16,
        occurred_at_ms: 1_766_900_001_000,
    };

    assert!(
        write_panic_record_preserving_first(&panic_path, &first_panic)
            .expect("write first panic"),
        "first panic must create crash_<pid>.json and return Ok(true)"
    );
    assert!(
        !write_panic_record_preserving_first(&panic_path, &secondary_panic)
            .expect("preserve first panic on secondary panic"),
        "secondary panic for the same PID must return Ok(false) and leave crash_<pid>.json untouched"
    );

    let on_disk: CapturedPanicRecord =
        serde_json::from_slice(&std::fs::read(&panic_path).expect("read panic file"))
            .expect("parse panic record");
    assert_eq!(on_disk.location, first_panic.location);
    assert_eq!(on_disk.error_summary, first_panic.error_summary);
    assert_eq!(on_disk.backtrace_scrubbed, first_panic.backtrace_scrubbed);
    assert_eq!(on_disk.occurred_at_ms, first_panic.occurred_at_ms);

    let recovered =
        load_pending_crash_report(None, &tmp).expect("load_pending_crash_report must recover Panic #1");
    assert_eq!(recovered.location, first_panic.location);
    assert_eq!(recovered.error_summary, first_panic.error_summary);
    assert_eq!(recovered.backtrace_scrubbed, first_panic.backtrace_scrubbed);

    let _ = std::fs::remove_dir_all(&tmp);
}
