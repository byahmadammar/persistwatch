//! Human-readable terminal table formatters for CLI `scan` and `diff` output.
//!
//! Enforces centralized display sanitization (stripping ANSI/OSC escapes,
//! `BiDi` Trojan-Source overrides, and C0/C1/DEL/NUL controls) on every dynamic
//! field, crisp column alignment with right-aligned tabular ages, and strict
//! `NO_COLOR` compliance.

use std::fmt::Write;
use std::io::IsTerminal;

use crate::model::{PersistenceEntry, RiskLevel, ScanSnapshot, SignatureStatus};
use crate::safety::SAFETY_BANNER;
use crate::sanitize::{sanitize_and_truncate, sanitize_display};
use crate::snapshot::{DiffItem, DiffKind, DiffReport};

const TABLE_WIDTH: usize = 122;

const ANSI_RESET: &str = "\x1b[0m";
const ANSI_BOLD: &str = "\x1b[1m";
const ANSI_DIM: &str = "\x1b[2m";
const ANSI_CRIT: &str = "\x1b[1;31m";
const ANSI_HIGH: &str = "\x1b[31m";
const ANSI_MED: &str = "\x1b[33m";
const ANSI_LOW: &str = "\x1b[36m";
const ANSI_CLEAN: &str = "\x1b[32m";

/// Returns `true` when ANSI color styling is permitted for interactive CLI output.
///
/// Respects the [`NO_COLOR`](https://no-color.org/) standard, `CLICOLOR=0`,
/// `TERM=dumb`, and disables color automatically when stdout is not a TTY.
pub fn should_use_color() -> bool {
    should_use_color_with_env(
        std::io::stdout().is_terminal(),
        std::env::var_os("NO_COLOR").as_deref(),
        std::env::var_os("CLICOLOR").as_deref(),
        std::env::var_os("TERM").as_deref(),
    )
}

fn should_use_color_with_env(
    is_tty: bool,
    no_color: Option<&std::ffi::OsStr>,
    clicolor: Option<&std::ffi::OsStr>,
    term: Option<&std::ffi::OsStr>,
) -> bool {
    if !is_tty {
        return false;
    }
    if no_color.is_some_and(|v| !v.is_empty()) {
        return false;
    }
    if clicolor.is_some_and(|v| v == "0") {
        return false;
    }
    if term.is_some_and(|v| v == "dumb") {
        return false;
    }
    true
}

fn paint(text: &str, code: &str, use_color: bool) -> String {
    if use_color {
        format!("{code}{text}{ANSI_RESET}")
    } else {
        text.to_string()
    }
}

fn risk_ansi(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::Critical => ANSI_CRIT,
        RiskLevel::High => ANSI_HIGH,
        RiskLevel::Medium => ANSI_MED,
        RiskLevel::Low => ANSI_LOW,
        RiskLevel::Clean => ANSI_CLEAN,
    }
}

fn sig_ansi(sig: SignatureStatus) -> &'static str {
    if sig.is_trusted() {
        ANSI_CLEAN
    } else if sig.is_concerning() {
        ANSI_HIGH
    } else {
        ANSI_DIM
    }
}

fn diff_ansi(kind: DiffKind) -> &'static str {
    match kind {
        DiffKind::Added => ANSI_MED,
        DiffKind::Changed => ANSI_CRIT,
        DiffKind::Removed => ANSI_LOW,
        DiffKind::Unchanged => ANSI_DIM,
    }
}

/// Renders a `ScanSnapshot` as a plain, ANSI-free structured terminal report.
pub fn render_snapshot_table(snapshot: &ScanSnapshot) -> String {
    render_snapshot_table_styled(snapshot, false)
}

/// Renders a `ScanSnapshot` as a structured terminal report, optionally using
/// restrained semantic ANSI colors when `use_color` is `true`.
pub fn render_snapshot_table_styled(snapshot: &ScanSnapshot, use_color: bool) -> String {
    let mut out = String::new();
    let rule = "─".repeat(TABLE_WIDTH);

    let title = format!(
        "PersistWatch v{} — Windows Persistence & Autostart Audit",
        sanitize_display(&snapshot.tool_version)
    );
    let _ = writeln!(out, "{}", paint(&title, ANSI_BOLD, use_color));
    let _ = writeln!(out, "{}", paint(SAFETY_BANNER, ANSI_DIM, use_color));
    let _ = writeln!(
        out,
        "Host: {} | OS: {} | User: {} | Mode: {} | Captured: {}",
        sanitize_display(&snapshot.hostname),
        sanitize_display(&snapshot.os),
        sanitize_display(&snapshot.username),
        sanitize_display(&snapshot.mode),
        snapshot.captured_at.format("%Y-%m-%d %H:%M:%S UTC")
    );
    let _ = writeln!(
        out,
        "Summary: {} total | CRITICAL: {} | HIGH: {} | MEDIUM: {} | LOW: {} | CLEAN: {} | Unsigned/Untrusted: {} | Missing: {}",
        snapshot.summary.total_entries,
        snapshot.summary.critical,
        snapshot.summary.high,
        snapshot.summary.medium,
        snapshot.summary.low,
        snapshot.summary.clean,
        snapshot.summary.unsigned_or_untrusted,
        snapshot.summary.missing_files,
    );
    let _ = writeln!(out, "{}", paint(&rule, ANSI_DIM, use_color));
    let header_line = format!(
        "{:<9} {:<11} {:<28} {:<14} {:>5}  {:<22} TARGET / COMMAND",
        "RISK", "CATEGORY", "NAME", "SIGNATURE", "AGE", "PUBLISHER"
    );
    let _ = writeln!(out, "{}", paint(&header_line, ANSI_BOLD, use_color));
    let _ = writeln!(out, "{}", paint(&rule, ANSI_DIM, use_color));

    if snapshot.entries.is_empty() {
        let _ = writeln!(out, "(no persistence entries matched the current filters)");
    } else {
        for entry in &snapshot.entries {
            write_entry_row(&mut out, entry, use_color);
        }
    }

    if !snapshot.warnings.is_empty() {
        let _ = writeln!(out, "\nWarnings ({}):", snapshot.warnings.len());
        for w in &snapshot.warnings {
            let _ = writeln!(
                out,
                "  [!] {} ({}): {}",
                w.category.short_label(),
                sanitize_display(&w.location),
                sanitize_display(&w.message)
            );
        }
    }

    out
}

fn write_entry_row(out: &mut String, entry: &PersistenceEntry, use_color: bool) {
    let sig_status = entry
        .signature_status()
        .unwrap_or(SignatureStatus::NotApplicable);
    let age = entry
        .age_days()
        .map_or_else(|| "-".to_string(), |d| format!("{d}d"));
    let publisher = entry.publisher().unwrap_or("-");
    let target = entry
        .target_path
        .as_deref()
        .or(entry.command.as_deref())
        .unwrap_or("-");

    // Pad before applying ANSI sequences so columns align identically with and without color.
    let risk_col = paint(
        &format!("{:<9}", entry.risk_level.label()),
        risk_ansi(entry.risk_level),
        use_color,
    );
    let sig_col = paint(
        &format!("{:<14}", sanitize_and_truncate(sig_status.label(), 13)),
        sig_ansi(sig_status),
        use_color,
    );

    let _ = writeln!(
        out,
        "{risk_col} {:<11} {:<28} {sig_col} {:>5}  {:<22} {}",
        entry.category.short_label(),
        sanitize_and_truncate(&entry.name, 27),
        age,
        sanitize_and_truncate(publisher, 21),
        sanitize_and_truncate(target, 56),
    );

    let clean_loc = sanitize_display(&entry.location);
    if let Some(sha) = entry.sha256() {
        let clean_sha = sanitize_display(sha);
        let short_sha: String = clean_sha.chars().take(16).collect();
        let detail = format!("          Location: {clean_loc} | SHA-256: {short_sha}...");
        let _ = writeln!(out, "{}", paint(&detail, ANSI_DIM, use_color));
    } else {
        let detail = format!("          Location: {clean_loc}");
        let _ = writeln!(out, "{}", paint(&detail, ANSI_DIM, use_color));
    }

    for hint in &entry.risk_hints {
        let mitre = hint
            .mitre_attack
            .as_deref()
            .map_or_else(String::new, |m| format!(" [{}]", sanitize_display(m)));
        let sev_tag = paint(
            &format!("[{}]", hint.severity.label()),
            risk_ansi(hint.severity),
            use_color,
        );
        let _ = writeln!(
            out,
            "          * {sev_tag}{mitre} {} — {}",
            sanitize_display(&hint.title),
            sanitize_display(&hint.description)
        );
    }
}

/// Renders a `DiffReport` as a plain, ANSI-free structured terminal diff report.
pub fn render_diff_table(diff: &DiffReport) -> String {
    render_diff_table_styled(diff, false)
}

/// Renders a `DiffReport` as a structured terminal diff report, optionally using
/// restrained semantic ANSI colors when `use_color` is `true`.
pub fn render_diff_table_styled(diff: &DiffReport, use_color: bool) -> String {
    let mut out = String::new();
    let rule = "─".repeat(TABLE_WIDTH);

    let title = format!(
        "PersistWatch v{} — Baseline Diff Report",
        sanitize_display(&diff.tool_version)
    );
    let _ = writeln!(out, "{}", paint(&title, ANSI_BOLD, use_color));
    let _ = writeln!(out, "{}", paint(SAFETY_BANNER, ANSI_DIM, use_color));
    let _ = writeln!(
        out,
        "Baseline: {} ({})  -->  Current: {} ({})",
        sanitize_display(&diff.baseline_hostname),
        diff.baseline_captured_at.format("%Y-%m-%d %H:%M:%S UTC"),
        sanitize_display(&diff.current_hostname),
        diff.current_captured_at.format("%Y-%m-%d %H:%M:%S UTC"),
    );
    let _ = writeln!(
        out,
        "Diff Summary: +{} Added | ~{} Changed | -{} Removed | ={} Unchanged | High/Critical Changes: {}",
        diff.summary.added,
        diff.summary.changed,
        diff.summary.removed,
        diff.summary.unchanged,
        diff.summary.high_or_critical_changes
    );
    let _ = writeln!(out, "{}", paint(&rule, ANSI_DIM, use_color));
    let header_line = format!(
        "{:<11} {:<9} {:<11} {:<28} LOCATION",
        "CHANGE", "RISK", "CATEGORY", "NAME"
    );
    let _ = writeln!(out, "{}", paint(&header_line, ANSI_BOLD, use_color));
    let _ = writeln!(out, "{}", paint(&rule, ANSI_DIM, use_color));

    if diff.items.is_empty() {
        let _ = writeln!(
            out,
            "(no differences detected between baseline and current snapshot)"
        );
    } else {
        for item in &diff.items {
            write_diff_row(&mut out, item, use_color);
        }
    }

    out
}

fn write_diff_row(out: &mut String, item: &DiffItem, use_color: bool) {
    let change_raw = format!("{} {}", item.kind.symbol(), item.kind.label());
    let change_col = paint(
        &format!("{change_raw:<11}"),
        diff_ansi(item.kind),
        use_color,
    );
    let risk_col = paint(
        &format!("{:<9}", item.effective_risk.label()),
        risk_ansi(item.effective_risk),
        use_color,
    );

    let _ = writeln!(
        out,
        "{change_col} {risk_col} {:<11} {:<28} {}",
        item.category.short_label(),
        sanitize_and_truncate(&item.name, 27),
        sanitize_and_truncate(&item.location, 60),
    );

    for fc in &item.field_changes {
        let before = sanitize_display(fc.before.as_deref().unwrap_or("<none>"));
        let after = sanitize_display(fc.after.as_deref().unwrap_or("<none>"));
        let _ = writeln!(
            out,
            "          Δ {}: {}  ==>  {}",
            sanitize_display(&fc.field),
            before,
            after
        );
    }
    for hint in &item.diff_risk_hints {
        let sev_tag = paint(
            &format!("[{}]", hint.severity.label()),
            risk_ansi(hint.severity),
            use_color,
        );
        let _ = writeln!(
            out,
            "          ! {sev_tag} {} — {}",
            sanitize_display(&hint.title),
            sanitize_display(&hint.description)
        );
    }
    if let Some(curr) = &item.current {
        for hint in &curr.risk_hints {
            let sev_tag = paint(
                &format!("[{}]", hint.severity.label()),
                risk_ansi(hint.severity),
                use_color,
            );
            let _ = writeln!(
                out,
                "          * {sev_tag} {}",
                sanitize_display(&hint.title)
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::CollectorConfig;
    use crate::demo::{generate_demo_baseline, generate_demo_current};
    use crate::model::{Category, CollectorWarning, FileEvidence, SignatureInfo};
    use crate::sanitize::truncate_chars;
    use crate::snapshot::diff_snapshots;
    use chrono::Utc;
    use std::ffi::OsStr;

    #[test]
    fn truncates_multibyte_unicode_safely() {
        let arabic = "أداة فحص نقاط الثبات والاستمرارية في ويندوز";
        let truncated = truncate_chars(arabic, 10);
        assert_eq!(truncated.chars().count(), 10);
        assert!(truncated.ends_with('…'));
    }

    #[test]
    fn renders_snapshot_and_diff_tables() {
        let cfg = CollectorConfig::default();
        let base = generate_demo_baseline(&cfg);
        let curr = generate_demo_current(&cfg);
        let diff = diff_snapshots(&base, &curr, false);

        let snap_txt = render_snapshot_table(&curr);
        assert!(snap_txt.contains("STRICT READ-ONLY MODE"));
        assert!(snap_txt.contains("sethc.exe"));
        assert!(snap_txt.contains("SHA-256:"));
        assert!(!snap_txt.contains('\x1b'));

        let diff_txt = render_diff_table(&diff);
        assert!(diff_txt.contains("Baseline Diff Report"));
        assert!(diff_txt.contains("+ ADDED"));
        assert!(diff_txt.contains("~ CHANGED"));
        assert!(!diff_txt.contains('\x1b'));
    }

    #[test]
    fn obeys_no_color_clicolor_dumb_term_and_non_tty() {
        assert!(should_use_color_with_env(
            true,
            None,
            None,
            Some(OsStr::new("xterm-256color"))
        ));
        assert!(!should_use_color_with_env(
            false,
            None,
            None,
            Some(OsStr::new("xterm-256color"))
        ));
        assert!(!should_use_color_with_env(
            true,
            Some(OsStr::new("1")),
            None,
            None
        ));
        assert!(should_use_color_with_env(
            true,
            Some(OsStr::new("")),
            None,
            None
        ));
        assert!(!should_use_color_with_env(
            true,
            None,
            Some(OsStr::new("0")),
            None
        ));
        assert!(!should_use_color_with_env(
            true,
            None,
            None,
            Some(OsStr::new("dumb"))
        ));
    }

    #[test]
    fn strips_ansi_osc52_bidi_and_c0_from_cli_tables() {
        let evil = "evil\x1b]52;c;cHduZWQ=\x07\x1b[2J\u{202E}gpj.exe\r\nSPOOF\0\x07";
        let mut entry = PersistenceEntry::new(Category::RunKeys, evil, evil);
        entry.command = Some(evil.to_string());
        entry.target_path = Some(evil.to_string());
        entry.evidence = Some(FileEvidence {
            path: evil.to_string(),
            exists: true,
            size_bytes: Some(12),
            sha256: Some(evil.to_string()),
            created_at: None,
            modified_at: None,
            age_days: Some(1),
            signature: SignatureInfo {
                status: SignatureStatus::Unsigned,
                publisher: Some(evil.to_string()),
                issuer: None,
                is_microsoft: false,
                catalog_path: None,
                error_detail: None,
            },
        });

        let snap = ScanSnapshot::new(
            Utc::now(),
            evil,
            evil,
            evil,
            "live",
            vec![Category::RunKeys],
            vec![entry],
            vec![CollectorWarning {
                category: Category::RunKeys,
                location: evil.to_string(),
                message: evil.to_string(),
            }],
        );
        let empty = ScanSnapshot::new(
            Utc::now(),
            "base",
            "win",
            "u",
            "live",
            vec![Category::RunKeys],
            vec![],
            vec![],
        );
        let diff = diff_snapshots(&empty, &snap, false);

        for txt in [render_snapshot_table(&snap), render_diff_table(&diff)] {
            assert!(!txt.contains('\x1b'));
            assert!(!txt.contains('\u{202E}'));
            assert!(!txt.contains('\0'));
            assert!(!txt.contains('\x07'));
            assert!(!txt.contains("cHduZWQ="));
            assert!(txt.contains("evilgpj.exe"));
        }
    }
}
