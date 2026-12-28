//! Human-readable terminal table formatters for CLI `scan` and `diff` output.

use std::fmt::Write;

use crate::model::{PersistenceEntry, ScanSnapshot};
use crate::safety::SAFETY_BANNER;
use crate::snapshot::{DiffItem, DiffReport};

/// Renders a `ScanSnapshot` as a structured terminal report.
pub fn render_snapshot_table(snapshot: &ScanSnapshot) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "PersistWatch v{} — Windows Persistence & Autostart Audit",
        snapshot.tool_version
    );
    let _ = writeln!(out, "{SAFETY_BANNER}");
    let _ = writeln!(
        out,
        "Host: {} | OS: {} | User: {} | Mode: {} | Captured: {}",
        snapshot.hostname,
        snapshot.os,
        snapshot.username,
        snapshot.mode,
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
    let _ = writeln!(out, "{}", "─".repeat(120));
    let _ = writeln!(
        out,
        "{:<9} {:<10} {:<28} {:<14} {:<6} {:<24} TARGET / COMMAND",
        "RISK", "CATEGORY", "NAME", "SIGNATURE", "AGE", "PUBLISHER"
    );
    let _ = writeln!(out, "{}", "─".repeat(120));

    if snapshot.entries.is_empty() {
        let _ = writeln!(out, "(no persistence entries matched the current filters)");
    } else {
        for entry in &snapshot.entries {
            write_entry_row(&mut out, entry);
        }
    }

    if !snapshot.warnings.is_empty() {
        let _ = writeln!(out, "\nWarnings ({}):", snapshot.warnings.len());
        for w in &snapshot.warnings {
            let _ = writeln!(
                out,
                "  [!] {} ({}): {}",
                w.category.short_label(),
                w.location,
                w.message
            );
        }
    }

    out
}

fn write_entry_row(out: &mut String, entry: &PersistenceEntry) {
    let sig = entry.signature_status().map_or("N/A", |s| s.label());
    let age = entry
        .age_days()
        .map_or_else(|| "-".to_string(), |d| format!("{d}d"));
    let publisher = entry.publisher().unwrap_or("-");
    let target = entry
        .target_path
        .as_deref()
        .or(entry.command.as_deref())
        .unwrap_or("-");

    let _ = writeln!(
        out,
        "{:<9} {:<10} {:<28} {:<14} {:<6} {:<24} {}",
        entry.risk_level.label(),
        entry.category.short_label(),
        truncate(&entry.name, 27),
        truncate(sig, 13),
        age,
        truncate(publisher, 23),
        truncate(target, 56),
    );

    if let Some(sha) = entry.sha256() {
        let short_sha: String = sha.chars().take(16).collect();
        let _ = writeln!(
            out,
            "          Location: {} | SHA-256: {short_sha}...",
            entry.location
        );
    } else {
        let _ = writeln!(out, "          Location: {}", entry.location);
    }

    for hint in &entry.risk_hints {
        let mitre = hint
            .mitre_attack
            .as_deref()
            .map_or_else(String::new, |m| format!(" [{m}]"));
        let _ = writeln!(
            out,
            "          * [{}]{} {} — {}",
            hint.severity.label(),
            mitre,
            hint.title,
            hint.description
        );
    }
}

/// Renders a `DiffReport` as a structured terminal diff report.
pub fn render_diff_table(diff: &DiffReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "PersistWatch v{} — Baseline Diff Report",
        diff.tool_version
    );
    let _ = writeln!(out, "{SAFETY_BANNER}");
    let _ = writeln!(
        out,
        "Baseline: {} ({})  -->  Current: {} ({})",
        diff.baseline_hostname,
        diff.baseline_captured_at.format("%Y-%m-%d %H:%M:%S UTC"),
        diff.current_hostname,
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
    let _ = writeln!(out, "{}", "─".repeat(120));
    let _ = writeln!(
        out,
        "{:<9} {:<9} {:<10} {:<28} LOCATION",
        "CHANGE", "RISK", "CATEGORY", "NAME"
    );
    let _ = writeln!(out, "{}", "─".repeat(120));

    if diff.items.is_empty() {
        let _ = writeln!(
            out,
            "(no differences detected between baseline and current snapshot)"
        );
    } else {
        for item in &diff.items {
            write_diff_row(&mut out, item);
        }
    }

    out
}

fn write_diff_row(out: &mut String, item: &DiffItem) {
    let _ = writeln!(
        out,
        "{:<9} {:<9} {:<10} {:<28} {}",
        format!("{} {}", item.kind.symbol(), item.kind.label()),
        item.effective_risk.label(),
        item.category.short_label(),
        truncate(&item.name, 27),
        truncate(&item.location, 60),
    );

    for fc in &item.field_changes {
        let before = fc.before.as_deref().unwrap_or("<none>");
        let after = fc.after.as_deref().unwrap_or("<none>");
        let _ = writeln!(out, "          Δ {}: {}  ==>  {}", fc.field, before, after);
    }
    for hint in &item.diff_risk_hints {
        let _ = writeln!(
            out,
            "          ! [{}] {} — {}",
            hint.severity.label(),
            hint.title,
            hint.description
        );
    }
    if let Some(curr) = &item.current {
        for hint in &curr.risk_hints {
            let _ = writeln!(
                out,
                "          * [{}] {}",
                hint.severity.label(),
                hint.title
            );
        }
    }
}

fn truncate(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else if max_chars > 1 {
        let prefix: String = s.chars().take(max_chars - 1).collect();
        format!("{prefix}…")
    } else {
        "…".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::CollectorConfig;
    use crate::demo::{generate_demo_baseline, generate_demo_current};
    use crate::snapshot::diff_snapshots;

    #[test]
    fn truncates_multibyte_unicode_safely() {
        let arabic = "أداة فحص نقاط الثبات والاستمرارية في ويندوز";
        let truncated = truncate(arabic, 10);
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

        let diff_txt = render_diff_table(&diff);
        assert!(diff_txt.contains("Baseline Diff Report"));
        assert!(diff_txt.contains("+ ADDED"));
        assert!(diff_txt.contains("~ CHANGED"));
    }
}
