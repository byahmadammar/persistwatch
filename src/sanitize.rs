//! Centralized display sanitization for terminal, TUI, and HTML outputs.
//!
//! Strips terminal escape injections (7-bit & 8-bit ANSI CSI, OSC including
//! OSC 52 clipboard / OSC 8 hyperlink / OSC 0 title, DCS/SOS/PM/APC, and
//! 2-byte ESC sequences), Unicode `BiDi` Trojan-Source overrides (`U+202A..=U+202E`,
//! `U+2066..=U+2069`, `U+200E..=U+200F`, `U+061C`), and C0/C1/DEL/NUL control
//! characters while preserving underlying domain data (`ScanSnapshot`,
//! `PersistenceEntry`, `DiffReport`) verbatim for JSON exports and baseline diffing.

use std::iter::Peekable;
use std::str::Chars;

/// Returns `true` if `ch` is a Unicode Bidirectional (`BiDi`) override, isolate,
/// embedding, or directional mark commonly abused in Trojan-Source spoofing.
#[inline]
pub const fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' // Arabic Letter Mark (ALM)
        | '\u{200E}'..='\u{200F}' // LRM, RLM
        | '\u{202A}'..='\u{202E}' // LRE, RLE, PDF, LRO, RLO
        | '\u{2066}'..='\u{2069}' // LRI, RLI, FSI, PDI
    )
}

/// Sanitizes untrusted text for safe single-line or wrapped display across TUI,
/// CLI tables, and HTML reports without mutating underlying forensic records.
///
/// Specifically:
/// - Strips 7-bit ESC (`0x1B`) ANSI CSI, OSC (e.g., OSC 52 clipboard hijack,
///   OSC 8 hyperlinks, OSC 0/2 title spoofing), DCS/SOS/PM/APC, and 2-byte/nF escapes.
/// - Strips 8-bit C1 escape sequences (`0x9B` CSI, `0x9D` OSC, `0x90` DCS,
///   `0x98` SOS, `0x9E` PM, `0x9F` APC).
/// - Strips Unicode `BiDi` Trojan-Source control characters and BOM (`U+FEFF`).
/// - Normalizes `\r\n`, `\r`, `\n`, `\t`, `U+2028`, and `U+2029` to single ASCII spaces.
/// - Strips all other C0 (`0x00..=0x1F`), DEL (`0x7F`), and C1 (`0x80..=0x9F`) controls.
/// - Preserves legitimate Unicode (Arabic, CJK, accented Latin, 4-byte emoji, ZWJ).
pub fn sanitize_display(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            // 7-bit ESC sequence introducer
            '\x1B' => consume_esc_sequence(&mut chars),
            // 8-bit C1 CSI
            '\u{009B}' => consume_csi(&mut chars),
            // 8-bit C1 OSC / DCS / SOS / PM / APC string sequences
            '\u{009D}' | '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}' => {
                consume_string_sequence(&mut chars);
            }
            // Line breaks & tabs -> single ASCII space (collapse CRLF to one space)
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push(' ');
            }
            '\n' | '\t' | '\u{2028}' | '\u{2029}' => out.push(' '),
            // Strip BOM / `BiDi` Trojan-Source / C0 / DEL / C1 controls
            '\u{FEFF}' => {}
            c if is_bidi_control(c) => {}
            c if c.is_control() => {}
            c => out.push(c),
        }
    }

    out
}

/// Consumes an escape sequence after the initial `ESC` (`\x1B`) has been read.
fn consume_esc_sequence(chars: &mut Peekable<Chars<'_>>) {
    let Some(&next) = chars.peek() else {
        return;
    };

    match next {
        // CSI: ESC [ ...
        '[' => {
            chars.next();
            consume_csi(chars);
        }
        // OSC (]), DCS (P), SOS (X), PM (^), APC (_): string sequences terminated by BEL or ST
        ']' | 'P' | 'X' | '^' | '_' => {
            chars.next();
            consume_string_sequence(chars);
        }
        // nF escape sequences: intermediate bytes 0x20..=0x2F followed by final 0x30..=0x7E
        c if ('\x20'..='\x2F').contains(&c) => {
            chars.next();
            while let Some(&ic) = chars.peek() {
                if ('\x20'..='\x2F').contains(&ic) {
                    chars.next();
                } else {
                    break;
                }
            }
            if let Some(&fin) = chars.peek() {
                if ('\x30'..='\x7E').contains(&fin) {
                    chars.next();
                }
            }
        }
        // 2-byte escape sequences: ESC followed by 0x30..=0x7E (e.g. ESC c, ESC 7, ESC 8, ESC M)
        c if ('\x30'..='\x7E').contains(&c) => {
            chars.next();
        }
        // Anything else (control char or non-ASCII): leave it for main loop to handle
        _ => {}
    }
}

/// Consumes CSI parameter (`0x30..=0x3F`), intermediate (`0x20..=0x2F`), and final (`0x40..=0x7E`) bytes.
fn consume_csi(chars: &mut Peekable<Chars<'_>>) {
    while let Some(&c) = chars.peek() {
        if ('\x30'..='\x3F').contains(&c) {
            chars.next();
        } else {
            break;
        }
    }
    while let Some(&c) = chars.peek() {
        if ('\x20'..='\x2F').contains(&c) {
            chars.next();
        } else {
            break;
        }
    }
    if let Some(&c) = chars.peek() {
        if ('\x40'..='\x7E').contains(&c) {
            chars.next();
        }
    }
}

/// Consumes an OSC / DCS / SOS / PM / APC string sequence until BEL (`\x07`),
/// 7-bit ST (`ESC \`), 8-bit ST (`U+009C`), or end-of-string.
fn consume_string_sequence(chars: &mut Peekable<Chars<'_>>) {
    while let Some(c) = chars.next() {
        match c {
            '\x07' | '\u{009C}' => break,
            '\x1B' => {
                if chars.peek() == Some(&'\\') {
                    chars.next();
                    break;
                }
                // Another ESC sequence started without terminating ST; consume it cleanly.
                consume_esc_sequence(chars);
                break;
            }
            _ => {}
        }
    }
}

/// Truncates `input` safely on Unicode scalar (`char`) boundaries to at most
/// `max_chars` characters, appending `…` when truncated.
///
/// Never byte-slices and never panics on empty strings, multi-byte UTF-8
/// (Arabic, CJK, 4-byte emoji, ZWJ), or `max_chars == 0`.
pub fn truncate_chars(input: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut iter = input.chars();
    let prefix: String = iter.by_ref().take(max_chars).collect();
    if iter.next().is_none() {
        prefix
    } else if max_chars == 1 {
        "…".to_string()
    } else {
        let shortened: String = prefix.chars().take(max_chars - 1).collect();
        format!("{shortened}…")
    }
}

/// Sanitizes `input` for display and truncates it safely to at most `max_chars`
/// Unicode scalar values.
pub fn sanitize_and_truncate(input: &str, max_chars: usize) -> String {
    let clean = sanitize_display(input);
    truncate_chars(&clean, max_chars)
}

/// Returns `true` if `input` contains any control characters, ESC sequences,
/// or `BiDi` Trojan-Source overrides that [`sanitize_display`] would remove.
pub fn has_unsafe_display_chars(input: &str) -> bool {
    input.chars().any(|c| {
        c.is_control() || is_bidi_control(c) || matches!(c, '\u{FEFF}' | '\u{2028}' | '\u{2029}')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_bidi_trojan_source_controls_and_preserves_arabic_and_emoji() {
        let bidi_spoof = "invoice_\u{202E}gpj.exe\u{202C}";
        assert_eq!(sanitize_display(bidi_spoof), "invoice_gpj.exe");

        let all_bidi = concat!(
            "a",
            "\u{061C}",
            "\u{200E}\u{200F}",
            "\u{202A}\u{202B}\u{202C}\u{202D}\u{202E}",
            "\u{2066}\u{2067}\u{2068}\u{2069}",
            "\u{FEFF}",
            "b"
        );
        assert_eq!(sanitize_display(all_bidi), "ab");
        assert!(!has_unsafe_display_chars(&sanitize_display(all_bidi)));

        // Legitimate Arabic, 4-byte emoji, and ZWJ sequences remain intact.
        let benign = r"C:\Users\أحمد\مجلد\🛡️_👨‍👩‍👧‍👦_app.exe";
        assert_eq!(sanitize_display(benign), benign);
    }

    #[test]
    fn strips_ansi_csi_osc52_osc8_osc0_dcs_and_c1_escapes() {
        // OSC 52 clipboard hijack (BEL terminated)
        let osc52 = "safe\x1b]52;c;cHduZWQ=\x07name";
        assert_eq!(sanitize_display(osc52), "safename");

        // OSC 8 hyperlink spoofing (ST terminated)
        let osc8 = "\x1b]8;;https://evil.example\x1b\\ClickMe\x1b]8;;\x1b\\";
        assert_eq!(sanitize_display(osc8), "ClickMe");

        // OSC 0 terminal title injection
        let osc0 = "start\x1b]0;PWNED TITLE\x07end";
        assert_eq!(sanitize_display(osc0), "startend");

        // CSI color / screen clear / cursor move
        let csi = "\x1b[31;1mRED\x1b[2J\x1b[H\x1b[0mplain";
        assert_eq!(sanitize_display(csi), "REDplain");

        // DCS sequence
        let dcs = "pre\x1bP1$r0m\x1b\\post";
        assert_eq!(sanitize_display(dcs), "prepost");

        // 8-bit C1 CSI & OSC
        let c1 = "a\u{009B}31mb\u{009D}0;title\u{009C}c\u{0090}dcs\u{009C}d";
        assert_eq!(sanitize_display(c1), "abcd");

        // Bare/unterminated ESC & 2-byte reset ESC c
        assert_eq!(sanitize_display("x\x1bcy\x1b(Bz\x1b"), "xyz");
    }

    #[test]
    fn strips_c0_del_nul_and_normalizes_newlines() {
        let dirty = "line1\r\nline2\nline3\tcol\0\x07\x08\x7F\u{0085}end";
        let clean = sanitize_display(dirty);
        assert_eq!(clean, "line1 line2 line3 colend");
        assert!(!clean.contains('\0'));
        assert!(!clean.contains('\r'));
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\x7F'));
        assert!(!has_unsafe_display_chars(&clean));
    }

    #[test]
    fn truncates_utf8_and_edge_cases_without_panicking() {
        assert_eq!(truncate_chars("", 0), "");
        assert_eq!(truncate_chars("", 10), "");
        assert_eq!(truncate_chars("hello", 0), "");
        assert_eq!(truncate_chars("hello", 1), "…");
        assert_eq!(truncate_chars("a", 1), "a");
        assert_eq!(truncate_chars("أداة فحص نقاط الثبات", 8), "أداة فح…");
        assert_eq!(
            truncate_chars("🛡️🔒🔥🚀✨", 3),
            "🛡️…".chars().take(3).collect::<String>()
        );
        let emoji_trunc = truncate_chars("🔒🔥🚀✨", 3);
        assert_eq!(emoji_trunc, "🔒🔥…");

        // Huge string stress
        let huge = "أ".repeat(50_000);
        let t = sanitize_and_truncate(&huge, 32);
        assert_eq!(t.chars().count(), 32);
        assert!(t.ends_with('…'));
    }
}
