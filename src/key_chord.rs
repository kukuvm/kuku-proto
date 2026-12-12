//! Universal cross-platform key alias & modifier chord parser (`docs/11` §10.1 P0-1).
//!
//! Zero I/O, zero platform dependencies. Shared identically by:
//! - Controller MCP validation & `KrpInputPacket::HidKey` fallback (`kuku-remote/crate/src/mcp_core.rs`)
//! - Official `kuku` CLI (`kuku remote key ...`)
//! - Desktop & Mobile Host backends (`desktop_host_{windows,macos,linux}.rs`, `agent_host.rs`)

use serde::{Deserialize, Serialize};

/// Standard USB HID modifier bitmask (matches `KrpInputPacket::HidKey.modifiers`).
pub const HID_MOD_LCTRL: u8 = 0x01;
pub const HID_MOD_LSHIFT: u8 = 0x02;
pub const HID_MOD_LALT: u8 = 0x04;
pub const HID_MOD_LMETA: u8 = 0x08;
pub const HID_MOD_RCTRL: u8 = 0x10;
pub const HID_MOD_RSHIFT: u8 = 0x20;
pub const HID_MOD_RALT: u8 = 0x40;
pub const HID_MOD_RMETA: u8 = 0x80;

/// Canonical parsed key action: either a standard USB HID Usage Page `0x07` key + modifier chord,
/// or a host-level OS macro that cannot be represented as a single HID chord.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ParsedKeyAction {
    /// Standard USB HID Page `0x07` key tap with optional transient modifiers.
    HidChord {
        /// Bitmask of `HID_MOD_*` modifiers to hold while tapping `usb_hid_usage`.
        modifiers: u8,
        /// USB HID Usage Page `0x07` code (including `0xE0..=0xE7` when tapping a bare modifier key).
        usb_hid_usage: u16,
        /// Normalized human-readable chord label (e.g. `"enter"`, `"ctrl+m"`, `"cmd+shift+p"`).
        canonical: String,
    },
    /// Host-level OS/session macro handled directly by `send_key_combo`.
    SystemMacro(&'static str),
}

/// Parses a single modifier name (case-insensitive) into its `HID_MOD_*` bit.
pub fn parse_modifier_bit(raw: &str) -> Option<u8> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ctrl" | "control" | "ctl" | "lctrl" | "left_ctrl" | "leftcontrol" => Some(HID_MOD_LCTRL),
        "rctrl" | "right_ctrl" | "rightcontrol" => Some(HID_MOD_RCTRL),
        "shift" | "shft" | "lshift" | "left_shift" | "leftshift" => Some(HID_MOD_LSHIFT),
        "rshift" | "right_shift" | "rightshift" => Some(HID_MOD_RSHIFT),
        "alt" | "opt" | "option" | "menu" | "lalt" | "left_alt" | "leftalt" | "leftoption" => {
            Some(HID_MOD_LALT)
        }
        "ralt" | "altgr" | "right_alt" | "rightalt" | "rightoption" => Some(HID_MOD_RALT),
        "meta" | "cmd" | "command" | "win" | "windows" | "super" | "gui" | "os" | "lmeta"
        | "lwin" | "lcmd" | "left_meta" => Some(HID_MOD_LMETA),
        "rmeta" | "rwin" | "rcmd" | "right_meta" => Some(HID_MOD_RMETA),
        _ => None,
    }
}

/// Maps a normalized base key name (lowercase, punctuation or alias) to `(usb_hid_usage, extra_mods, canonical_key)`.
/// `extra_mods` is non-zero only when a shifted ASCII symbol like `'!'` or `'+'` or `':'` is passed directly.
pub fn parse_base_hid_key(raw: &str) -> Option<(u16, u8, &'static str)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Single-character exact punctuation / shifted symbol fast path before lowercasing
    if trimmed.len() == 1 {
        let b = trimmed.as_bytes()[0];
        match b {
            b'a'..=b'z' => {
                let idx = (b - b'a') as usize;
                return Some((0x04 + idx as u16, 0, ALPHA_NAMES[idx]));
            }
            b'A'..=b'Z' => {
                let idx = (b - b'A') as usize;
                return Some((0x04 + idx as u16, 0, ALPHA_NAMES[idx]));
            }
            b'1'..=b'9' => {
                let idx = (b - b'1') as usize;
                return Some((0x1E + idx as u16, 0, DIGIT_1_9_NAMES[idx]));
            }
            b'0' => return Some((0x27, 0, "0")),
            b' ' => return Some((0x2C, 0, "space")),
            b'\n' | b'\r' => return Some((0x28, 0, "enter")),
            b'\t' => return Some((0x2B, 0, "tab")),
            b'-' => return Some((0x2D, 0, "minus")),
            b'_' => return Some((0x2D, HID_MOD_LSHIFT, "minus")),
            b'=' => return Some((0x2E, 0, "equal")),
            b'+' => return Some((0x2E, HID_MOD_LSHIFT, "equal")),
            b'[' => return Some((0x2F, 0, "bracket_left")),
            b'{' => return Some((0x2F, HID_MOD_LSHIFT, "bracket_left")),
            b']' => return Some((0x30, 0, "bracket_right")),
            b'}' => return Some((0x30, HID_MOD_LSHIFT, "bracket_right")),
            b'\\' => return Some((0x31, 0, "backslash")),
            b'|' => return Some((0x31, HID_MOD_LSHIFT, "backslash")),
            b';' => return Some((0x33, 0, "semicolon")),
            b':' => return Some((0x33, HID_MOD_LSHIFT, "semicolon")),
            b'\'' => return Some((0x34, 0, "quote")),
            b'"' => return Some((0x34, HID_MOD_LSHIFT, "quote")),
            b'`' => return Some((0x35, 0, "backquote")),
            b'~' => return Some((0x35, HID_MOD_LSHIFT, "backquote")),
            b',' => return Some((0x36, 0, "comma")),
            b'<' => return Some((0x36, HID_MOD_LSHIFT, "comma")),
            b'.' => return Some((0x37, 0, "period")),
            b'>' => return Some((0x37, HID_MOD_LSHIFT, "period")),
            b'/' => return Some((0x38, 0, "slash")),
            b'?' => return Some((0x38, HID_MOD_LSHIFT, "slash")),
            b'!' => return Some((0x1E, HID_MOD_LSHIFT, "1")),
            b'@' => return Some((0x1F, HID_MOD_LSHIFT, "2")),
            b'#' => return Some((0x20, HID_MOD_LSHIFT, "3")),
            b'$' => return Some((0x21, HID_MOD_LSHIFT, "4")),
            b'%' => return Some((0x22, HID_MOD_LSHIFT, "5")),
            b'^' => return Some((0x23, HID_MOD_LSHIFT, "6")),
            b'&' => return Some((0x24, HID_MOD_LSHIFT, "7")),
            b'*' => return Some((0x25, HID_MOD_LSHIFT, "8")),
            b'(' => return Some((0x26, HID_MOD_LSHIFT, "9")),
            b')' => return Some((0x27, HID_MOD_LSHIFT, "0")),
            _ => {}
        }
    }

    let lower = trimmed.to_ascii_lowercase().replace('-', "_");
    // Support Web/DOM `KeyA`..`KeyZ` and `Digit0`..`Digit9` codes
    if let Some(rest) = lower.strip_prefix("key")
        && rest.len() == 1
        && rest.as_bytes()[0].is_ascii_lowercase()
    {
        let idx = (rest.as_bytes()[0] - b'a') as usize;
        return Some((0x04 + idx as u16, 0, ALPHA_NAMES[idx]));
    }
    if let Some(rest) = lower.strip_prefix("digit")
        && rest.len() == 1
        && rest.as_bytes()[0].is_ascii_digit()
    {
        let d = rest.as_bytes()[0];
        if d == b'0' {
            return Some((0x27, 0, "0"));
        }
        let idx = (d - b'1') as usize;
        return Some((0x1E + idx as u16, 0, DIGIT_1_9_NAMES[idx]));
    }

    let mapped = match lower.as_str() {
        "enter" | "return" | "ret" | "cr" | "lf" => (0x28, 0, "enter"),
        "kp_enter" | "numpad_enter" | "numpadenter" => (0x58, 0, "kp_enter"),
        "esc" | "escape" => (0x29, 0, "escape"),
        "backspace" | "bksp" | "bs" => (0x2A, 0, "backspace"),
        "tab" => (0x2B, 0, "tab"),
        "space" | "spacebar" | "spc" => (0x2C, 0, "space"),
        "minus" | "hyphen" | "dash" => (0x2D, 0, "minus"),
        "equal" | "equals" => (0x2E, 0, "equal"),
        "plus" => (0x2E, HID_MOD_LSHIFT, "equal"),
        "bracket_left" | "bracketleft" | "lbracket" | "left_bracket" => (0x2F, 0, "bracket_left"),
        "bracket_right" | "bracketright" | "rbracket" | "right_bracket" => {
            (0x30, 0, "bracket_right")
        }
        "backslash" | "bslash" => (0x31, 0, "backslash"),
        "semicolon" => (0x33, 0, "semicolon"),
        "quote" | "apostrophe" | "single_quote" => (0x34, 0, "quote"),
        "backquote" | "grave" | "backtick" => (0x35, 0, "backquote"),
        "tilde" => (0x35, HID_MOD_LSHIFT, "backquote"),
        "comma" => (0x36, 0, "comma"),
        "period" | "dot" => (0x37, 0, "period"),
        "slash" | "forwardslash" | "forward_slash" => (0x38, 0, "slash"),
        "caps_lock" | "capslock" | "caps" => (0x39, 0, "caps_lock"),
        "f1" => (0x3A, 0, "f1"),
        "f2" => (0x3B, 0, "f2"),
        "f3" => (0x3C, 0, "f3"),
        "f4" => (0x3D, 0, "f4"),
        "f5" => (0x3E, 0, "f5"),
        "f6" => (0x3F, 0, "f6"),
        "f7" => (0x40, 0, "f7"),
        "f8" => (0x41, 0, "f8"),
        "f9" => (0x42, 0, "f9"),
        "f10" => (0x43, 0, "f10"),
        "f11" => (0x44, 0, "f11"),
        "f12" => (0x45, 0, "f12"),
        "f13" => (0x68, 0, "f13"),
        "f14" => (0x69, 0, "f14"),
        "f15" => (0x6A, 0, "f15"),
        "f16" => (0x6B, 0, "f16"),
        "f17" => (0x6C, 0, "f17"),
        "f18" => (0x6D, 0, "f18"),
        "f19" => (0x6E, 0, "f19"),
        "f20" => (0x6F, 0, "f20"),
        "f21" => (0x70, 0, "f21"),
        "f22" => (0x71, 0, "f22"),
        "f23" => (0x72, 0, "f23"),
        "f24" => (0x73, 0, "f24"),
        "print_screen" | "printscreen" | "prtsc" | "prtscr" | "sysrq" => (0x46, 0, "print_screen"),
        "scroll_lock" | "scrolllock" => (0x47, 0, "scroll_lock"),
        "pause" | "break" => (0x48, 0, "pause"),
        "insert" | "ins" => (0x49, 0, "insert"),
        "home" => (0x4A, 0, "home"),
        "page_up" | "pageup" | "pgup" | "prior" => (0x4B, 0, "page_up"),
        "delete" | "del" | "forward_delete" | "forwarddelete" => (0x4C, 0, "delete"),
        "end" => (0x4D, 0, "end"),
        "page_down" | "pagedown" | "pgdn" | "next" => (0x4E, 0, "page_down"),
        "right" | "arrow_right" | "arrowright" => (0x4F, 0, "right"),
        "left" | "arrow_left" | "arrowleft" => (0x50, 0, "left"),
        "down" | "arrow_down" | "arrowdown" => (0x51, 0, "down"),
        "up" | "arrow_up" | "arrowup" => (0x52, 0, "up"),
        "num_lock" | "numlock" => (0x53, 0, "num_lock"),
        "kp_divide" | "numpad_divide" | "numpaddivide" => (0x54, 0, "kp_divide"),
        "kp_multiply" | "numpad_multiply" | "numpadmultiply" => (0x55, 0, "kp_multiply"),
        "kp_subtract" | "numpad_subtract" | "numpadsubtract" => (0x56, 0, "kp_subtract"),
        "kp_add" | "numpad_add" | "numpadadd" => (0x57, 0, "kp_add"),
        "kp_1" | "numpad1" | "numpad_1" => (0x59, 0, "kp_1"),
        "kp_2" | "numpad2" | "numpad_2" => (0x5A, 0, "kp_2"),
        "kp_3" | "numpad3" | "numpad_3" => (0x5B, 0, "kp_3"),
        "kp_4" | "numpad4" | "numpad_4" => (0x5C, 0, "kp_4"),
        "kp_5" | "numpad5" | "numpad_5" => (0x5D, 0, "kp_5"),
        "kp_6" | "numpad6" | "numpad_6" => (0x5E, 0, "kp_6"),
        "kp_7" | "numpad7" | "numpad_7" => (0x5F, 0, "kp_7"),
        "kp_8" | "numpad8" | "numpad_8" => (0x60, 0, "kp_8"),
        "kp_9" | "numpad9" | "numpad_9" => (0x61, 0, "kp_9"),
        "kp_0" | "numpad0" | "numpad_0" => (0x62, 0, "kp_0"),
        "kp_decimal" | "numpad_decimal" | "numpaddecimal" => (0x63, 0, "kp_decimal"),
        "kp_equal" | "numpad_equal" | "numpadequal" => (0x67, 0, "kp_equal"),
        "context_menu" | "contextmenu" | "apps" | "application" => (0x65, 0, "context_menu"),
        "volume_mute" | "audiovolumemute" | "mute" => (0x7F, 0, "volume_mute"),
        "volume_up" | "audiovolumeup" | "vol_up" => (0x80, 0, "volume_up"),
        "volume_down" | "audiovolumedown" | "vol_down" => (0x81, 0, "volume_down"),
        "media_play_pause" | "mediaplaypause" | "play_pause" => (0xE8, 0, "media_play_pause"),
        "media_next" | "mediatracknext" | "next_track" => (0xE9, 0, "media_next"),
        "media_prev" | "mediatrackprevious" | "prev_track" => (0xEA, 0, "media_prev"),
        "brightness_down" | "brightnessdown" => (0xEB, 0, "brightness_down"),
        "brightness_up" | "brightnessup" => (0xEC, 0, "brightness_up"),
        "eject" => (0xED, 0, "eject"),
        "fn" | "globe" | "fn_globe" => (0xEE, 0, "fn_globe"),
        // Standalone modifier key taps
        "ctrl" | "control" | "lctrl" | "left_ctrl" | "leftcontrol" => (0xE0, 0, "left_ctrl"),
        "shift" | "lshift" | "left_shift" | "leftshift" => (0xE1, 0, "left_shift"),
        "alt" | "opt" | "option" | "lalt" | "left_alt" | "leftalt" => (0xE2, 0, "left_alt"),
        "meta" | "cmd" | "command" | "win" | "windows" | "super" | "gui" | "lmeta" | "lwin" => {
            (0xE3, 0, "left_meta")
        }
        "rctrl" | "right_ctrl" | "rightcontrol" => (0xE4, 0, "right_ctrl"),
        "rshift" | "right_shift" | "rightshift" => (0xE5, 0, "right_shift"),
        "ralt" | "altgr" | "right_alt" | "rightalt" => (0xE6, 0, "right_alt"),
        "rmeta" | "rwin" | "rcmd" | "right_meta" => (0xE7, 0, "right_meta"),
        _ => return None,
    };
    Some(mapped)
}

const ALPHA_NAMES: [&str; 26] = [
    "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p", "q", "r", "s",
    "t", "u", "v", "w", "x", "y", "z",
];
const DIGIT_1_9_NAMES: [&str; 9] = ["1", "2", "3", "4", "5", "6", "7", "8", "9"];

fn match_system_macro(normalized_snake: &str) -> Option<&'static str> {
    match normalized_snake {
        "lock_screen" | "win_l" => Some("lock_screen"),
        "mission_control" | "win_tab" | "task_view" => Some("mission_control"),
        "app_expose" | "application_windows" => Some("app_expose"),
        "launchpad" => Some("launchpad"),
        "space_left" | "prev_space" | "desktop_left" => Some("space_left"),
        "space_right" | "next_space" | "desktop_right" => Some("space_right"),
        "input_source_switch" | "ime_switch" => Some("input_source_switch"),
        "emoji_picker" | "emoji" => Some("emoji_picker"),
        "lookup" | "quick_look" | "lookup_quicklook" => Some("lookup_quicklook"),
        "show_desktop" | "win_d" => Some("show_desktop"),
        "ctrl_alt_del" | "ctrl_alt_delete" => Some("ctrl_alt_del"),
        "task_manager" | "force_quit" => Some("task_manager"),
        "spotlight" | "start_menu" => Some("start_menu"),
        "close_window" => Some("close_window"),
        "minimize_window" => Some("minimize_window"),
        "screenshot" => Some("screenshot"),
        "host_mute_on" => Some("host_mute_on"),
        "host_mute_off" => Some("host_mute_off"),
        "wake_screen" => Some("wake_screen"),
        "release_all_modifiers" | "release_all" => Some("release_all_modifiers"),
        "sleep" | "suspend" => Some("sleep"),
        "hibernate" => Some("hibernate"),
        "copy" => Some("copy"),
        "paste" => Some("paste"),
        "cut" => Some("cut"),
        "select_all" => Some("select_all"),
        "undo" => Some("undo"),
        "redo" => Some("redo"),
        "save" => Some("save"),
        "find" => Some("find"),
        "notifications" => Some("notifications"),
        _ => None,
    }
}

fn format_canonical_chord(modifiers: u8, key_name: &str) -> String {
    let mut parts: Vec<&str> = Vec::with_capacity(5);
    if (modifiers & (HID_MOD_LCTRL | HID_MOD_RCTRL)) != 0 {
        parts.push("ctrl");
    }
    if (modifiers & (HID_MOD_LALT | HID_MOD_RALT)) != 0 {
        parts.push("alt");
    }
    if (modifiers & (HID_MOD_LSHIFT | HID_MOD_RSHIFT)) != 0 {
        parts.push("shift");
    }
    if (modifiers & (HID_MOD_LMETA | HID_MOD_RMETA)) != 0 {
        parts.push("meta");
    }
    parts.push(key_name);
    parts.join("+")
}

/// Parses a single key name, shortcut chord (`"enter"`, `"Escape"`, `"ctrl_m"`, `"Ctrl+Shift+I"`,
/// `"alt-f4"`, `"cmd_v"`, `"page_up"`), and optional explicit `extra_modifiers` array
/// (`["Control", "Shift"]`) into a deterministic `ParsedKeyAction`.
pub fn parse_key_chord(key: &str, extra_modifiers: &[String]) -> Result<ParsedKeyAction, String> {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return Err(
            "key must not be empty (examples: 'enter', 'Escape', 'Tab', 'Ctrl+C', 'ctrl_m', 'Alt+F4', or key='l' with modifiers=['Control'])"
                .to_owned(),
        );
    }
    if trimmed.len() > 128 {
        return Err("key string exceeds maximum length (128 bytes)".to_owned());
    }
    if extra_modifiers.len() > 8 {
        return Err("modifiers[] exceeds maximum length (8 items)".to_owned());
    }

    let mut explicit_mods: u8 = 0;
    for m in extra_modifiers {
        let Some(bit) = parse_modifier_bit(m) else {
            return Err(format!(
                "unsupported modifier '{m}' in modifiers[]; valid values: 'ctrl'/'Control', 'alt'/'Alt', 'shift'/'Shift', 'meta'/'Meta'/'cmd'/'win'"
            ));
        };
        explicit_mods |= bit;
    }

    // 1. If no extra modifiers were given, check exact host system macros first (`lock_screen`, `task_view`, `sleep`, etc.)
    let snake = trimmed.to_ascii_lowercase().replace(['+', '-'], "_");
    if explicit_mods == 0
        && let Some(sys) = match_system_macro(&snake)
    {
        return Ok(ParsedKeyAction::SystemMacro(sys));
    }

    // 2. Check if the entire `key` string itself is a single base key (handles `"page_up"`, `"arrow_down"`, `"+"`, `"-"`, `"enter"`).
    if let Some((usage, sym_mods, cname)) = parse_base_hid_key(trimmed) {
        let mods = explicit_mods | sym_mods;
        return Ok(ParsedKeyAction::HidChord {
            modifiers: mods,
            usb_hid_usage: usage,
            canonical: format_canonical_chord(mods, cname),
        });
    }

    // 3. Split chord tokens by `+` first if present (preserving `-` or `_` in base key like `Ctrl+page_up` or `Ctrl+-`).
    if trimmed.contains('+')
        && let Some(parsed) = try_parse_split_chord(trimmed, '+', explicit_mods)
    {
        return Ok(parsed);
    }

    // 4. Otherwise split by `_` or `-` from the left while leading tokens are valid modifiers
    //    (so `"ctrl_shift_page_up"` consumes `ctrl` + `shift` and parses trailing `"page_up"` intact,
    //    and `"ctrl_-"` consumes `ctrl` and parses trailing `"-"`!).
    let normalized_delim = if trimmed.contains('_') { '_' } else { '-' };
    if trimmed.contains(normalized_delim)
        && let Some(parsed) = try_parse_prefix_modifiers(trimmed, normalized_delim, explicit_mods)
    {
        return Ok(parsed);
    }

    Err(format!(
        "unsupported key or chord '{trimmed}'; valid examples: 'enter', 'Escape', 'Tab', 'Backspace', 'Delete', 'Up'/'Down'/'Left'/'Right', 'Page_Up', 'F1'..'F12', 'Ctrl+C', 'ctrl_m', 'Ctrl+Shift+I', 'Alt+Tab', 'Cmd+V', or key='l' with modifiers=['Control']"
    ))
}

fn try_parse_split_chord(raw: &str, sep: char, mut mods: u8) -> Option<ParsedKeyAction> {
    // Handle trailing literal `+` like `"Ctrl++"` or `"ctrl+shift++"`
    let (mod_part, tail_key) = if let Some(prefix) = raw.strip_suffix("++") {
        (prefix, "+")
    } else {
        raw.rsplit_once(sep)?
    };
    for tok in mod_part.split(sep) {
        let t = tok.trim();
        if t.is_empty() {
            return None;
        }
        mods |= parse_modifier_bit(t)?;
    }
    let (usage, sym_mods, cname) = parse_base_hid_key(tail_key)?;
    // If someone passed `"ctrl++"`, `+` itself has `HID_MOD_LSHIFT`, whereas in shortcuts like `Ctrl++` (zoom in)
    // browsers/editors expect `Ctrl + Equal` without forcing Shift unless Shift was explicitly listed.
    let final_mods = if tail_key.trim() == "+" {
        mods
    } else {
        mods | sym_mods
    };
    Some(ParsedKeyAction::HidChord {
        modifiers: final_mods,
        usb_hid_usage: usage,
        canonical: format_canonical_chord(final_mods, cname),
    })
}

fn try_parse_prefix_modifiers(raw: &str, sep: char, mut mods: u8) -> Option<ParsedKeyAction> {
    let mut rest = raw.trim();
    let mut consumed_any = false;
    while let Some((head, tail)) = rest.split_once(sep) {
        if tail.trim().is_empty() {
            break;
        }
        if let Some(bit) = parse_modifier_bit(head) {
            mods |= bit;
            consumed_any = true;
            rest = tail;
            // Check right away if `rest` is already a complete base key (e.g. `"page_up"`, `"arrow_left"`, `"-"`)!
            if let Some((usage, sym_mods, cname)) = parse_base_hid_key(rest) {
                let final_mods = mods | sym_mods;
                return Some(ParsedKeyAction::HidChord {
                    modifiers: final_mods,
                    usb_hid_usage: usage,
                    canonical: format_canonical_chord(final_mods, cname),
                });
            }
        } else {
            break;
        }
    }
    if consumed_any && let Some((usage, sym_mods, cname)) = parse_base_hid_key(rest) {
        let final_mods = mods | sym_mods;
        return Some(ParsedKeyAction::HidChord {
            modifiers: final_mods,
            usb_hid_usage: usage,
            canonical: format_canonical_chord(final_mods, cname),
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_keys_and_aliases_case_insensitively() {
        for alias in ["enter", "Enter", "RETURN", "Return"] {
            assert_eq!(
                parse_key_chord(alias, &[]).unwrap(),
                ParsedKeyAction::HidChord {
                    modifiers: 0,
                    usb_hid_usage: 0x28,
                    canonical: "enter".into(),
                }
            );
        }
        for alias in ["esc", "ESC", "Escape", "escape"] {
            assert_eq!(
                parse_key_chord(alias, &[]).unwrap(),
                ParsedKeyAction::HidChord {
                    modifiers: 0,
                    usb_hid_usage: 0x29,
                    canonical: "escape".into(),
                }
            );
        }
        assert_eq!(
            parse_key_chord("Page_Up", &[]).unwrap(),
            ParsedKeyAction::HidChord {
                modifiers: 0,
                usb_hid_usage: 0x4B,
                canonical: "page_up".into(),
            }
        );
        assert_eq!(
            parse_key_chord("ArrowDown", &[]).unwrap(),
            ParsedKeyAction::HidChord {
                modifiers: 0,
                usb_hid_usage: 0x51,
                canonical: "down".into(),
            }
        );
    }

    #[test]
    fn parses_arbitrary_ctrl_cmd_alt_shift_chords_and_modifiers_array() {
        assert_eq!(
            parse_key_chord("ctrl_m", &[]).unwrap(),
            ParsedKeyAction::HidChord {
                modifiers: HID_MOD_LCTRL,
                usb_hid_usage: 0x10,
                canonical: "ctrl+m".into(),
            }
        );
        assert_eq!(
            parse_key_chord("Control+Shift+I", &[]).unwrap(),
            ParsedKeyAction::HidChord {
                modifiers: HID_MOD_LCTRL | HID_MOD_LSHIFT,
                usb_hid_usage: 0x0C,
                canonical: "ctrl+shift+i".into(),
            }
        );
        assert_eq!(
            parse_key_chord("cmd_v", &[]).unwrap(),
            ParsedKeyAction::HidChord {
                modifiers: HID_MOD_LMETA,
                usb_hid_usage: 0x19,
                canonical: "meta+v".into(),
            }
        );
        assert_eq!(
            parse_key_chord("l", &["Control".to_owned()]).unwrap(),
            ParsedKeyAction::HidChord {
                modifiers: HID_MOD_LCTRL,
                usb_hid_usage: 0x0F,
                canonical: "ctrl+l".into(),
            }
        );
        assert_eq!(
            parse_key_chord("ctrl_shift_page_down", &[]).unwrap(),
            ParsedKeyAction::HidChord {
                modifiers: HID_MOD_LCTRL | HID_MOD_LSHIFT,
                usb_hid_usage: 0x4E,
                canonical: "ctrl+shift+page_down".into(),
            }
        );
        assert_eq!(
            parse_key_chord("Shift+Insert", &[]).unwrap(),
            ParsedKeyAction::HidChord {
                modifiers: HID_MOD_LSHIFT,
                usb_hid_usage: 0x49,
                canonical: "shift+insert".into(),
            }
        );
    }

    #[test]
    fn preserves_system_macros_including_sleep_hibernate_and_task_view() {
        assert_eq!(
            parse_key_chord("lock_screen", &[]).unwrap(),
            ParsedKeyAction::SystemMacro("lock_screen")
        );
        assert_eq!(
            parse_key_chord("task_view", &[]).unwrap(),
            ParsedKeyAction::SystemMacro("mission_control")
        );
        assert_eq!(
            parse_key_chord("sleep", &[]).unwrap(),
            ParsedKeyAction::SystemMacro("sleep")
        );
        assert_eq!(
            parse_key_chord("hibernate", &[]).unwrap(),
            ParsedKeyAction::SystemMacro("hibernate")
        );
        assert_eq!(
            parse_key_chord("launchpad", &[]).unwrap(),
            ParsedKeyAction::SystemMacro("launchpad")
        );
        assert_eq!(
            parse_key_chord("space_left", &[]).unwrap(),
            ParsedKeyAction::SystemMacro("space_left")
        );
        assert_eq!(
            parse_key_chord("NumpadEqual", &[]).unwrap(),
            ParsedKeyAction::HidChord {
                modifiers: 0,
                usb_hid_usage: 0x67,
                canonical: "kp_equal".into(),
            }
        );
        assert_eq!(
            parse_key_chord("MediaPlayPause", &[]).unwrap(),
            ParsedKeyAction::HidChord {
                modifiers: 0,
                usb_hid_usage: 0xE8,
                canonical: "media_play_pause".into(),
            }
        );
    }

    #[test]
    fn rejects_invalid_keys_with_helpful_examples() {
        let err = parse_key_chord("nonexistent_hyper_banana", &[]).unwrap_err();
        assert!(err.contains("valid examples"));
        let mod_err = parse_key_chord("l", &["BogusMod".to_owned()]).unwrap_err();
        assert!(mod_err.contains("unsupported modifier"));
    }
}
