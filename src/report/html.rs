//! Self-contained, offline-safe, zero-JavaScript, XSS-escaped HTML security audit
//! report generator for `ScanSnapshot` and `DiffReport` artifacts.
//!
//! Styled in the **Aegis Native** Light/Dark design system with a pure-CSS
//! `Auto | Light | Dark` theme switcher, pure-CSS severity/change-kind filters,
//! strict Content-Security-Policy (`default-src 'none'; style-src 'unsafe-inline'; img-src data:;`),
//! print-ready responsive tables, and centralized `BiDi`/ANSI/control-char sanitization.

use std::fmt::Write;
use std::path::Path;

use crate::error::Result;
use crate::model::{Category, PersistenceEntry, RiskLevel, ScanSnapshot, SignatureStatus};
use crate::safety::SAFETY_BANNER;
use crate::sanitize::sanitize_display;
use crate::snapshot::{DiffKind, DiffReport};

/// Strict zero-script Content-Security-Policy emitted in every HTML report.
pub const REPORT_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src data:;";

/// Sanitizes terminal/`BiDi`/control characters and escapes HTML special characters
/// to prevent XSS, `BiDi` Trojan-Source spoofing, and raw control-char bleed.
pub fn escape_html(input: &str) -> String {
    let clean = sanitize_display(input);
    let mut out = String::with_capacity(clean.len());
    for ch in clean.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Renders a standalone HTML report for a `ScanSnapshot` (optionally including
/// a paired `DiffReport` when scanned against a baseline).
pub fn render_snapshot_html(snapshot: &ScanSnapshot, diff: Option<&DiffReport>) -> String {
    let mut html = String::with_capacity(36 * 1024);
    let title = format!(
        "PersistWatch Audit — {}",
        sanitize_display(&snapshot.hostname)
    );
    write_html_head(&mut html, &title);

    // Pure-CSS Auto / Light / Dark radio inputs (zero JavaScript).
    write_theme_radios(&mut html);

    let _ = writeln!(html, "<div class=\"page\"><div class=\"container\">");

    // Top Header Bar
    let captured = snapshot
        .captured_at
        .format("%Y-%m-%d %H:%M:%S UTC")
        .to_string();
    write_top_header(
        &mut html,
        &snapshot.tool_version,
        "Windows Persistence & Autostart Security Audit",
        &captured,
        &snapshot.mode,
        "READ-ONLY AUDIT",
    );

    // Host & Read-Only Safety Strip
    let _ = writeln!(
        html,
        "<section class=\"meta-strip\" aria-label=\"Scan Metadata\">"
    );
    let _ = writeln!(html, "<div class=\"meta-row\">");
    write_meta_pair(&mut html, "Host", &snapshot.hostname);
    write_meta_pair(&mut html, "OS", &snapshot.os);
    write_meta_pair(&mut html, "User", &snapshot.username);
    write_meta_pair(&mut html, "Mode", &snapshot.mode);
    let _ = writeln!(html, "</div>");
    let _ = writeln!(
        html,
        "<div class=\"safety-note\"><span class=\"dot dot-safe\" aria-hidden=\"true\"></span>{}</div>",
        escape_html(SAFETY_BANNER)
    );
    let _ = writeln!(html, "</section>");

    // Unified hairline-separated KPI metrics strip
    let sum = &snapshot.summary;
    let _ = writeln!(
        html,
        "<section class=\"kpi-strip\" aria-label=\"Audit Summary\">"
    );
    write_kpi_cell(
        &mut html,
        "Total Entries",
        sum.total_entries,
        "accent",
        &format!("{} categories audited", Category::all().len()),
    );
    write_kpi_cell(
        &mut html,
        "Critical",
        sum.critical,
        if sum.critical > 0 { "crit" } else { "muted" },
        "Immediate analyst review",
    );
    write_kpi_cell(
        &mut html,
        "High / Medium",
        sum.high + sum.medium,
        if sum.high > 0 {
            "high"
        } else if sum.medium > 0 {
            "warn"
        } else {
            "muted"
        },
        &format!("{} High · {} Medium", sum.high, sum.medium),
    );
    write_kpi_cell(
        &mut html,
        "Low / Clean",
        sum.low + sum.clean,
        if sum.clean + sum.low > 0 {
            "safe"
        } else {
            "muted"
        },
        &format!("{} Low · {} Clean", sum.low, sum.clean),
    );
    write_kpi_cell(
        &mut html,
        "Unsigned / Untrusted",
        sum.unsigned_or_untrusted,
        if sum.unsigned_or_untrusted > 0 {
            "warn"
        } else {
            "muted"
        },
        &format!("{} missing target file(s)", sum.missing_files),
    );
    write_kpi_cell(
        &mut html,
        "Warnings",
        sum.warning_count,
        if sum.warning_count > 0 {
            "warn"
        } else {
            "muted"
        },
        "Non-fatal collector notices",
    );
    let _ = writeln!(html, "</section>");

    // Optional Baseline Diff Summary & Table
    if let Some(d) = diff {
        write_diff_section(&mut html, d, false);
    }

    // Category Breakdown Panel
    let _ = writeln!(
        html,
        "<section class=\"panel\"><div class=\"panel-head\"><h2>Category Breakdown</h2><span class=\"panel-meta\">{} total entries</span></div><div class=\"panel-body\"><div class=\"cat-grid\">",
        sum.total_entries
    );
    for cat in Category::all() {
        let count = sum.by_category.get(cat.cli_name()).copied().unwrap_or(0);
        let _ = writeln!(
            html,
            "<div class=\"cat-chip\"><span class=\"cat-name\">{}</span><strong class=\"num\">{count}</strong></div>",
            escape_html(cat.display_name())
        );
    }
    let _ = writeln!(html, "</div></div></section>");

    // Discovered Persistence Entries Panel with pure-CSS Risk Filter Pills
    let _ = writeln!(
        html,
        "<section class=\"panel\"><div class=\"panel-head\"><h2>Discovered Persistence Entries ({})</h2><span class=\"panel-meta\">Filter by severity (pure CSS · zero JS)</span></div><div class=\"panel-body entries-scope\">",
        snapshot.entries.len()
    );

    // Pure-CSS risk filter radios
    let _ = writeln!(
        html,
        r#"<input type="radio" name="pw-risk-filter" id="rf-all" class="sr-radio" checked>
<input type="radio" name="pw-risk-filter" id="rf-critical" class="sr-radio">
<input type="radio" name="pw-risk-filter" id="rf-high" class="sr-radio">
<input type="radio" name="pw-risk-filter" id="rf-medium" class="sr-radio">
<input type="radio" name="pw-risk-filter" id="rf-low" class="sr-radio">
<input type="radio" name="pw-risk-filter" id="rf-clean" class="sr-radio">"#
    );
    let _ = writeln!(
        html,
        "<div class=\"filter-bar\" role=\"group\" aria-label=\"Filter entries by risk level\">\
<label for=\"rf-all\">All <span class=\"num\">{}</span></label>\
<label for=\"rf-critical\"><span class=\"dot dot-crit\"></span>Critical <span class=\"num\">{}</span></label>\
<label for=\"rf-high\"><span class=\"dot dot-high\"></span>High <span class=\"num\">{}</span></label>\
<label for=\"rf-medium\"><span class=\"dot dot-warn\"></span>Medium <span class=\"num\">{}</span></label>\
<label for=\"rf-low\"><span class=\"dot dot-low\"></span>Low <span class=\"num\">{}</span></label>\
<label for=\"rf-clean\"><span class=\"dot dot-safe\"></span>Clean <span class=\"num\">{}</span></label>\
</div>",
        sum.total_entries, sum.critical, sum.high, sum.medium, sum.low, sum.clean
    );

    let _ = writeln!(
        html,
        r#"<div class="table-wrap">
<table id="pw-table">
<thead>
  <tr>
    <th>Risk</th>
    <th>Category</th>
    <th>Entry &amp; Location</th>
    <th>Signature / Publisher</th>
    <th class="col-num">Age</th>
    <th>Details &amp; Risk Analysis</th>
  </tr>
</thead>
<tbody>"#
    );

    if snapshot.entries.is_empty() {
        let _ = writeln!(
            html,
            "<tr class=\"empty-row\"><td colspan=\"6\">No persistence entries matched the current scan scope.</td></tr>"
        );
    } else {
        for entry in &snapshot.entries {
            write_entry_html_row(&mut html, entry);
        }
    }

    let _ = writeln!(html, "</tbody></table></div></div></section>");

    // Collector Warnings Section
    if !snapshot.warnings.is_empty() {
        let _ = writeln!(
            html,
            "<section class=\"panel\"><div class=\"panel-head\"><h2>Collector Warnings ({})</h2><span class=\"panel-meta\">Non-fatal read-only notices</span></div><div class=\"panel-body\"><ul class=\"warn-list\">",
            snapshot.warnings.len()
        );
        for w in &snapshot.warnings {
            let _ = writeln!(
                html,
                "<li><span class=\"tag\">{}</span> <code>{}</code> — {}</li>",
                escape_html(w.category.display_name()),
                escape_html(&w.location),
                escape_html(&w.message)
            );
        }
        let _ = writeln!(html, "</ul></div></section>");
    }

    let _ = writeln!(
        html,
        "<footer>Generated by PersistWatch v{} in strict read-only mode · Self-contained offline report · Zero JavaScript &amp; zero external assets.</footer>",
        escape_html(&snapshot.tool_version)
    );
    let _ = writeln!(html, "</div></div></body></html>");
    html
}

/// Renders a standalone HTML report exclusively for a `DiffReport`.
pub fn render_diff_html(diff: &DiffReport) -> String {
    let mut html = String::with_capacity(28 * 1024);
    let title = format!(
        "PersistWatch Baseline Diff — {}",
        sanitize_display(&diff.current_hostname)
    );
    write_html_head(&mut html, &title);
    write_theme_radios(&mut html);

    let _ = writeln!(html, "<div class=\"page\"><div class=\"container\">");

    let generated = diff
        .generated_at
        .format("%Y-%m-%d %H:%M:%S UTC")
        .to_string();
    write_top_header(
        &mut html,
        &diff.tool_version,
        "Baseline Snapshot Comparison & Drift Report",
        &generated,
        "baseline-diff",
        "READ-ONLY DIFF",
    );

    let _ = writeln!(
        html,
        "<section class=\"meta-strip\" aria-label=\"Comparison Metadata\">"
    );
    let _ = writeln!(html, "<div class=\"meta-row\">");
    write_meta_pair(&mut html, "Baseline Host", &diff.baseline_hostname);
    write_meta_pair(
        &mut html,
        "Baseline Time",
        &diff
            .baseline_captured_at
            .format("%Y-%m-%d %H:%M:%S UTC")
            .to_string(),
    );
    write_meta_pair(&mut html, "Current Host", &diff.current_hostname);
    write_meta_pair(
        &mut html,
        "Current Time",
        &diff
            .current_captured_at
            .format("%Y-%m-%d %H:%M:%S UTC")
            .to_string(),
    );
    let _ = writeln!(html, "</div>");
    let _ = writeln!(
        html,
        "<div class=\"safety-note\"><span class=\"dot dot-safe\" aria-hidden=\"true\"></span>{}</div>",
        escape_html(SAFETY_BANNER)
    );
    let _ = writeln!(html, "</section>");

    write_diff_section(&mut html, diff, true);

    let _ = writeln!(
        html,
        "<footer>Generated by PersistWatch v{} in strict read-only mode · Self-contained offline diff report · Zero JavaScript &amp; zero external assets.</footer>",
        escape_html(&diff.tool_version)
    );
    let _ = writeln!(html, "</div></div></body></html>");
    html
}

/// Writes an HTML snapshot report (with optional diff) atomically to disk.
pub fn write_snapshot_html(
    path: &Path,
    snapshot: &ScanSnapshot,
    diff: Option<&DiffReport>,
) -> Result<()> {
    let body = render_snapshot_html(snapshot, diff);
    crate::write_bytes_atomic(path, body.as_bytes())
}

/// Writes an HTML diff report atomically to disk.
pub fn write_diff_html(path: &Path, diff: &DiffReport) -> Result<()> {
    let body = render_diff_html(diff);
    crate::write_bytes_atomic(path, body.as_bytes())
}

fn write_theme_radios(html: &mut String) {
    let _ = writeln!(
        html,
        r#"<input type="radio" name="pw-theme" id="pw-theme-auto" class="sr-radio" checked>
<input type="radio" name="pw-theme" id="pw-theme-light" class="sr-radio">
<input type="radio" name="pw-theme" id="pw-theme-dark" class="sr-radio">"#
    );
}

fn write_top_header(
    html: &mut String,
    version: &str,
    subtitle: &str,
    captured_utc: &str,
    mode: &str,
    posture_badge: &str,
) {
    let _ = writeln!(
        html,
        r#"<header class="topbar">
  <div class="brand">
    <div class="brand-mark" aria-hidden="true">
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
        <path d="M12 2L4 5v6c0 5.25 3.4 9.74 8 11 4.6-1.26 8-5.75 8-11V5l-8-3z"/>
        <path d="M9 12l2 2 4-4"/>
      </svg>
    </div>
    <div>
      <div class="brand-title-row">
        <h1>PersistWatch</h1>
        <span class="ver-tag">v{}</span>
      </div>
      <p class="subtitle">{}</p>
    </div>
  </div>
  <div class="theme-switch" role="group" aria-label="Color Theme">
    <label for="pw-theme-auto">Auto</label>
    <label for="pw-theme-light">Light</label>
    <label for="pw-theme-dark">Dark</label>
  </div>
  <div class="topbar-meta">
    <div class="meta-line"><span>Captured</span><strong class="num">{}</strong></div>
    <div class="meta-line"><span>Mode</span><strong>{}</strong></div>
    <div class="posture-badge"><span class="dot dot-safe" aria-hidden="true"></span>{}</div>
  </div>
</header>"#,
        escape_html(version),
        escape_html(subtitle),
        escape_html(captured_utc),
        escape_html(mode),
        escape_html(posture_badge),
    );
}

fn write_diff_section(html: &mut String, diff: &DiffReport, interactive: bool) {
    let _ = writeln!(
        html,
        "<section class=\"panel\"><div class=\"panel-head\"><h2>Baseline Diff Summary</h2><span class=\"panel-meta\">{} diff item(s)</span></div>",
        diff.items.len()
    );

    let _ = writeln!(html, "<div class=\"kpi-strip kpi-strip-5 kpi-embedded\">");
    write_kpi_cell(
        html,
        "Added (+)",
        diff.summary.added,
        if diff.summary.added > 0 {
            "warn"
        } else {
            "muted"
        },
        "New since baseline",
    );
    write_kpi_cell(
        html,
        "Changed (~)",
        diff.summary.changed,
        if diff.summary.changed > 0 {
            "crit"
        } else {
            "muted"
        },
        "Modified hash, path, or signer",
    );
    write_kpi_cell(
        html,
        "Removed (-)",
        diff.summary.removed,
        if diff.summary.removed > 0 {
            "accent"
        } else {
            "muted"
        },
        "Absent in current scan",
    );
    write_kpi_cell(
        html,
        "Unchanged (=)",
        diff.summary.unchanged,
        if diff.summary.unchanged > 0 {
            "safe"
        } else {
            "muted"
        },
        "Matches baseline state",
    );
    write_kpi_cell(
        html,
        "High / Critical Changes",
        diff.summary.high_or_critical_changes,
        if diff.summary.high_or_critical_changes > 0 {
            "crit"
        } else {
            "muted"
        },
        "Escalated drift alerts",
    );
    let _ = writeln!(html, "</div>");

    let _ = writeln!(html, "<div class=\"panel-body diff-scope\">");
    if diff.items.is_empty() {
        let _ = writeln!(
            html,
            "<p class=\"empty-note\">No changes detected compared to baseline.</p>"
        );
    } else {
        if interactive {
            let _ = writeln!(
                html,
                r#"<input type="radio" name="pw-diff-filter" id="df-all" class="sr-radio" checked>
<input type="radio" name="pw-diff-filter" id="df-added" class="sr-radio">
<input type="radio" name="pw-diff-filter" id="df-changed" class="sr-radio">
<input type="radio" name="pw-diff-filter" id="df-removed" class="sr-radio">
<input type="radio" name="pw-diff-filter" id="df-unchanged" class="sr-radio">"#
            );
            let _ = writeln!(
                html,
                "<div class=\"filter-bar\" role=\"group\" aria-label=\"Filter diff items by change type\">\
<label for=\"df-all\">All <span class=\"num\">{}</span></label>\
<label for=\"df-added\"><span class=\"dot dot-warn\"></span>Added <span class=\"num\">{}</span></label>\
<label for=\"df-changed\"><span class=\"dot dot-crit\"></span>Changed <span class=\"num\">{}</span></label>\
<label for=\"df-removed\"><span class=\"dot dot-accent\"></span>Removed <span class=\"num\">{}</span></label>\
<label for=\"df-unchanged\"><span class=\"dot dot-safe\"></span>Unchanged <span class=\"num\">{}</span></label>\
</div>",
                diff.items.len(),
                diff.summary.added,
                diff.summary.changed,
                diff.summary.removed,
                diff.summary.unchanged,
            );
        }

        let table_id = if interactive {
            " id=\"pw-diff-table\""
        } else {
            ""
        };
        let _ = writeln!(
            html,
            "<div class=\"table-wrap\"><table{table_id}><thead><tr><th>Change</th><th>Risk</th><th>Category</th><th>Entry &amp; Location</th><th>Changes &amp; Risk Hints</th></tr></thead><tbody>"
        );
        for item in &diff.items {
            let (diff_cls, diff_kind_val) = match item.kind {
                DiffKind::Added => ("diff-added", "added"),
                DiffKind::Changed => ("diff-changed", "changed"),
                DiffKind::Removed => ("diff-removed", "removed"),
                DiffKind::Unchanged => ("diff-unchanged", "unchanged"),
            };
            let _ = writeln!(
                html,
                "<tr data-kind=\"{diff_kind_val}\" data-risk=\"{}\"><td class=\"nowrap\"><span class=\"status-label {diff_cls}\">{} {}</span></td><td class=\"nowrap\">{}</td><td class=\"nowrap\"><span class=\"tag\">{}</span></td><td><strong class=\"entry-name\">{}</strong><div class=\"loc\">{}</div></td><td>",
                item.effective_risk.css_class(),
                escape_html(item.kind.symbol()),
                escape_html(item.kind.label()),
                risk_indicator_html(item.effective_risk),
                escape_html(item.category.short_label()),
                escape_html(&item.name),
                escape_html(&item.location),
            );

            for fc in &item.field_changes {
                let before = fc.before.as_deref().unwrap_or("<none>");
                let after = fc.after.as_deref().unwrap_or("<none>");
                let _ = writeln!(
                    html,
                    "<div class=\"delta\"><code>{}</code>: <span class=\"old\">{}</span> &rarr; <span class=\"new\">{}</span></div>",
                    escape_html(&fc.field),
                    escape_html(before),
                    escape_html(after)
                );
            }
            for hint in &item.diff_risk_hints {
                let _ = writeln!(
                    html,
                    "<div class=\"hint\">{} <strong>{}</strong> <span class=\"hint-desc\">— {}</span></div>",
                    risk_indicator_html(hint.severity),
                    escape_html(&hint.title),
                    escape_html(&hint.description)
                );
            }
            let _ = writeln!(html, "</td></tr>");
        }
        let _ = writeln!(html, "</tbody></table></div>");
    }
    let _ = writeln!(html, "</div></section>");
}

fn risk_indicator_html(risk: RiskLevel) -> String {
    let dot_cls = match risk {
        RiskLevel::Critical => "dot-crit",
        RiskLevel::High => "dot-high",
        RiskLevel::Medium => "dot-warn",
        RiskLevel::Low => "dot-low",
        RiskLevel::Clean => "dot-safe",
    };
    format!(
        "<span class=\"sev sev-{}\"><span class=\"dot {dot_cls}\" aria-hidden=\"true\"></span>{}</span>",
        risk.css_class(),
        risk.label()
    )
}

fn write_entry_html_row(html: &mut String, entry: &PersistenceEntry) {
    let sig_status = entry
        .signature_status()
        .unwrap_or(SignatureStatus::NotApplicable);
    let (sig_cls, sig_dot) = if sig_status.is_trusted() {
        ("sig-ok", "dot-safe")
    } else if sig_status.is_concerning() {
        ("sig-bad", "dot-crit")
    } else {
        ("sig-na", "dot-muted")
    };
    let publisher = entry.publisher().unwrap_or("—");
    let age = entry
        .age_days()
        .map_or_else(|| "—".to_string(), |d| format!("{d}d"));

    let _ = writeln!(
        html,
        "<tr data-cat=\"{}\" data-risk=\"{}\">",
        escape_html(entry.category.cli_name()),
        entry.risk_level.css_class(),
    );
    let _ = writeln!(
        html,
        "<td class=\"nowrap\">{}<div class=\"score num\">Score {}/100</div></td>",
        risk_indicator_html(entry.risk_level),
        entry.risk_score
    );
    let _ = writeln!(
        html,
        "<td class=\"nowrap\"><span class=\"tag\">{}</span></td>",
        escape_html(entry.category.short_label())
    );
    let _ = writeln!(
        html,
        "<td><strong class=\"entry-name\">{}</strong>{}<div class=\"loc\">{}</div></td>",
        escape_html(&entry.name),
        if entry.enabled {
            ""
        } else {
            " <span class=\"tag tag-muted\">DISABLED</span>"
        },
        escape_html(&entry.location)
    );
    let _ = writeln!(
        html,
        "<td class=\"nowrap\"><span class=\"sig {sig_cls}\"><span class=\"dot {sig_dot}\" aria-hidden=\"true\"></span>{}</span><div class=\"pub\">{}</div></td>",
        escape_html(sig_status.label()),
        escape_html(publisher)
    );
    let _ = writeln!(html, "<td class=\"col-num num\">{}</td>", escape_html(&age));

    let _ = writeln!(html, "<td>");
    if let Some(cmd) = &entry.command {
        let _ = writeln!(
            html,
            "<div class=\"cmd\"><code>{}</code></div>",
            escape_html(cmd)
        );
    }
    if let Some(args) = &entry.arguments {
        if !args.trim().is_empty() {
            let _ = writeln!(
                html,
                "<div class=\"cmd\"><span class=\"lbl-inline\">Args:</span> <code>{}</code></div>",
                escape_html(args)
            );
        }
    }
    for hint in &entry.risk_hints {
        let mitre = hint.mitre_attack.as_deref().map_or_else(String::new, |m| {
            format!(" <span class=\"mitre\">{}</span>", escape_html(m))
        });
        let _ = writeln!(
            html,
            "<div class=\"hint\">{} {} <strong>{}</strong> <span class=\"hint-desc\">— {}</span></div>",
            risk_indicator_html(hint.severity),
            mitre,
            escape_html(&hint.title),
            escape_html(&hint.description)
        );
    }

    let _ = writeln!(
        html,
        "<details><summary>Forensic Evidence &amp; Metadata</summary><dl class=\"kv\">"
    );
    if let Some(target) = &entry.target_path {
        write_kv(html, "Target Path", target);
    }
    if let Some(ev) = &entry.evidence {
        if let Some(sha) = &ev.sha256 {
            write_kv(html, "SHA-256", sha);
        }
        if let Some(sz) = ev.size_bytes {
            write_kv(html, "File Size", &format!("{sz} bytes"));
        }
        if let Some(mod_at) = ev.modified_at {
            write_kv(
                html,
                "Modified (UTC)",
                &mod_at.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
            );
        }
        if let Some(issuer) = &ev.signature.issuer {
            write_kv(html, "Cert Issuer", issuer);
        }
        if let Some(cat) = &ev.signature.catalog_path {
            write_kv(html, "Catalog File", cat);
        }
        if let Some(err_detail) = &ev.signature.error_detail {
            write_kv(html, "Verification Error", err_detail);
        }
    }
    for (k, v) in &entry.metadata {
        write_kv(html, k, v);
    }
    let _ = writeln!(html, "</dl></details></td></tr>");
}

fn write_kv(html: &mut String, k: &str, v: &str) {
    let _ = writeln!(
        html,
        "<dt>{}</dt><dd><code>{}</code></dd>",
        escape_html(k),
        escape_html(v)
    );
}

fn write_meta_pair(html: &mut String, label: &str, val: &str) {
    let _ = writeln!(
        html,
        "<div class=\"meta-pair\"><span>{}</span><strong>{}</strong></div>",
        escape_html(label),
        escape_html(val)
    );
}

fn write_kpi_cell(html: &mut String, label: &str, value: usize, tone: &str, caption: &str) {
    let _ = writeln!(
        html,
        "<div class=\"kpi-cell\"><div class=\"kpi-lbl\">{}</div><div class=\"kpi-val tone-{tone} num\">{value}</div><div class=\"kpi-cap\">{}</div></div>",
        escape_html(label),
        escape_html(caption),
    );
}

fn write_html_head(html: &mut String, title: &str) {
    let _ = write!(
        html,
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<title>{title}</title>
<style>
/* Aegis Native Light (default) */
:root,
.page {{
  --canvas: #F6F8FB;
  --surface: #FFFFFF;
  --recessed: #EEF2F7;
  --hairline: #DCE3EC;
  --hairline-soft: #E8EDF4;
  --ink: #0B1220;
  --ink-secondary: #475569;
  --ink-muted: #64748B;
  --accent: #0067C0;
  --accent-soft: #EBF3FC;
  --safe: #107C41;
  --low: #0F766E;
  --warn: #9A6700;
  --high: #C42B1C;
  --crit: #A4262C;
  --code-bg: #F1F5F9;
  --row-hover: #F8FAFC;
  --shadow: 0 1px 2px rgba(11, 18, 32, 0.04);
}}

/* Aegis Native Dark (Auto when OS prefers dark) */
@media (prefers-color-scheme: dark) {{
  #pw-theme-auto:checked ~ .page {{
    --canvas: #111318;
    --surface: #181B22;
    --recessed: #20242E;
    --hairline: #2A303C;
    --hairline-soft: #222733;
    --ink: #F1F5F9;
    --ink-secondary: #94A3B8;
    --ink-muted: #64748B;
    --accent: #3B82F6;
    --accent-soft: rgba(59, 130, 246, 0.14);
    --safe: #34D399;
    --low: #6EE7B7;
    --warn: #FBBF24;
    --high: #F87171;
    --crit: #EF4444;
    --code-bg: #12151C;
    --row-hover: #1D212B;
    --shadow: 0 1px 2px rgba(0, 0, 0, 0.25);
  }}
}}

/* Explicit Dark override */
#pw-theme-dark:checked ~ .page {{
  --canvas: #111318;
  --surface: #181B22;
  --recessed: #20242E;
  --hairline: #2A303C;
  --hairline-soft: #222733;
  --ink: #F1F5F9;
  --ink-secondary: #94A3B8;
  --ink-muted: #64748B;
  --accent: #3B82F6;
  --accent-soft: rgba(59, 130, 246, 0.14);
  --safe: #34D399;
  --low: #6EE7B7;
  --warn: #FBBF24;
  --high: #F87171;
  --crit: #EF4444;
  --code-bg: #12151C;
  --row-hover: #1D212B;
  --shadow: 0 1px 2px rgba(0, 0, 0, 0.25);
}}

/* Explicit Light override */
#pw-theme-light:checked ~ .page {{
  --canvas: #F6F8FB;
  --surface: #FFFFFF;
  --recessed: #EEF2F7;
  --hairline: #DCE3EC;
  --hairline-soft: #E8EDF4;
  --ink: #0B1220;
  --ink-secondary: #475569;
  --ink-muted: #64748B;
  --accent: #0067C0;
  --accent-soft: #EBF3FC;
  --safe: #107C41;
  --low: #0F766E;
  --warn: #9A6700;
  --high: #C42B1C;
  --crit: #A4262C;
  --code-bg: #F1F5F9;
  --row-hover: #F8FAFC;
  --shadow: 0 1px 2px rgba(11, 18, 32, 0.04);
}}

* {{ box-sizing: border-box; }}
html, body {{ margin: 0; padding: 0; }}
body {{
  font-family: "Segoe UI Variable", "Segoe UI", -apple-system, BlinkMacSystemFont, "Inter", Roboto, "Helvetica Neue", Arial, sans-serif;
  line-height: 1.48;
  -webkit-font-smoothing: antialiased;
}}
.sr-radio {{
  position: absolute;
  width: 1px;
  height: 1px;
  padding: 0;
  margin: -1px;
  overflow: hidden;
  clip: rect(0, 0, 0, 0);
  white-space: nowrap;
  border: 0;
}}
.page {{
  min-height: 100vh;
  background: var(--canvas);
  color: var(--ink);
  transition: background-color 0.15s ease, color 0.15s ease;
}}
.container {{
  max-width: 1380px;
  margin: 0 auto;
  padding: 24px 28px 40px;
}}
.num {{ font-variant-numeric: tabular-nums; }}
.nowrap {{ white-space: nowrap; }}

/* Top Header Bar */
.topbar {{
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 16px;
  background: var(--surface);
  border: 1px solid var(--hairline);
  border-radius: 10px;
  padding: 16px 20px;
  margin-bottom: 14px;
  box-shadow: var(--shadow);
}}
.brand {{ display: flex; align-items: center; gap: 14px; }}
.brand-mark {{
  width: 38px;
  height: 38px;
  border-radius: 8px;
  background: var(--accent-soft);
  border: 1px solid var(--hairline);
  color: var(--accent);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}}
.brand-title-row {{ display: flex; align-items: center; gap: 8px; }}
.topbar h1 {{
  margin: 0;
  font-size: 1.25rem;
  font-weight: 700;
  letter-spacing: -0.015em;
  color: var(--ink);
}}
.ver-tag {{
  font-size: 0.74rem;
  font-weight: 600;
  color: var(--ink-secondary);
  background: var(--recessed);
  border: 1px solid var(--hairline);
  border-radius: 5px;
  padding: 1px 7px;
  font-variant-numeric: tabular-nums;
}}
.subtitle {{ margin: 2px 0 0; font-size: 0.85rem; color: var(--ink-secondary); }}

/* Pure-CSS Segmented Theme Switch */
.theme-switch {{
  display: inline-flex;
  background: var(--recessed);
  border: 1px solid var(--hairline);
  border-radius: 7px;
  padding: 2px;
  gap: 2px;
}}
.theme-switch label {{
  cursor: pointer;
  padding: 4px 11px;
  font-size: 0.78rem;
  font-weight: 600;
  color: var(--ink-secondary);
  border-radius: 5px;
  user-select: none;
  border: 1px solid transparent;
}}
.theme-switch label:hover {{ color: var(--ink); }}
#pw-theme-auto:checked ~ .page .theme-switch label[for="pw-theme-auto"],
#pw-theme-light:checked ~ .page .theme-switch label[for="pw-theme-light"],
#pw-theme-dark:checked ~ .page .theme-switch label[for="pw-theme-dark"] {{
  background: var(--surface);
  color: var(--ink);
  border-color: var(--hairline);
  box-shadow: var(--shadow);
}}

.topbar-meta {{ text-align: right; font-size: 0.78rem; color: var(--ink-secondary); }}
.meta-line {{ display: flex; justify-content: flex-end; gap: 8px; }}
.meta-line strong {{ color: var(--ink); font-weight: 600; }}
.posture-badge {{
  display: inline-flex;
  align-items: center;
  gap: 6px;
  margin-top: 5px;
  padding: 2px 8px;
  font-size: 0.72rem;
  font-weight: 600;
  letter-spacing: 0.03em;
  color: var(--ink-secondary);
  background: var(--recessed);
  border: 1px solid var(--hairline);
  border-radius: 5px;
}}

/* Host & Safety Strip */
.meta-strip {{
  background: var(--surface);
  border: 1px solid var(--hairline);
  border-radius: 10px;
  padding: 12px 18px;
  margin-bottom: 14px;
  box-shadow: var(--shadow);
}}
.meta-row {{
  display: flex;
  flex-wrap: wrap;
  gap: 8px 28px;
  padding-bottom: 9px;
  border-bottom: 1px solid var(--hairline-soft);
}}
.meta-pair {{ display: flex; align-items: baseline; gap: 7px; font-size: 0.82rem; }}
.meta-pair span {{ color: var(--ink-muted); font-weight: 500; }}
.meta-pair strong {{ color: var(--ink); font-weight: 600; word-break: break-word; }}
.safety-note {{
  display: flex;
  align-items: center;
  gap: 8px;
  padding-top: 8px;
  font-size: 0.8rem;
  color: var(--ink-secondary);
}}

/* Flat Hairline-Separated KPI Strip */
.kpi-strip {{
  display: grid;
  grid-template-columns: repeat(6, minmax(0, 1fr));
  gap: 1px;
  background: var(--hairline);
  border: 1px solid var(--hairline);
  border-radius: 10px;
  overflow: hidden;
  margin-bottom: 16px;
  box-shadow: var(--shadow);
}}
.kpi-strip-5 {{ grid-template-columns: repeat(5, minmax(0, 1fr)); }}
.kpi-embedded {{
  border-radius: 0;
  border-left: 0;
  border-right: 0;
  border-top: 0;
  margin-bottom: 0;
  box-shadow: none;
}}
.kpi-cell {{
  background: var(--surface);
  padding: 14px 16px;
}}
.kpi-lbl {{
  font-size: 0.76rem;
  font-weight: 500;
  color: var(--ink-secondary);
}}
.kpi-val {{
  font-size: 1.5rem;
  font-weight: 700;
  letter-spacing: -0.02em;
  margin: 4px 0 3px;
  color: var(--ink);
}}
.kpi-val.tone-accent {{ color: var(--accent); }}
.kpi-val.tone-crit {{ color: var(--crit); }}
.kpi-val.tone-high {{ color: var(--high); }}
.kpi-val.tone-warn {{ color: var(--warn); }}
.kpi-val.tone-safe {{ color: var(--safe); }}
.kpi-val.tone-muted {{ color: var(--ink-muted); }}
.kpi-cap {{ font-size: 0.74rem; color: var(--ink-muted); }}

/* Panels */
.panel {{
  background: var(--surface);
  border: 1px solid var(--hairline);
  border-radius: 10px;
  overflow: hidden;
  margin-bottom: 16px;
  box-shadow: var(--shadow);
}}
.panel-head {{
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
  padding: 12px 18px;
  background: var(--recessed);
  border-bottom: 1px solid var(--hairline);
}}
.panel-head h2 {{
  margin: 0;
  font-size: 0.94rem;
  font-weight: 700;
  color: var(--ink);
}}
.panel-meta {{ font-size: 0.78rem; color: var(--ink-muted); font-variant-numeric: tabular-nums; }}
.panel-body {{ padding: 14px 18px; }}

/* Monochromatic Category Chips */
.cat-grid {{ display: flex; flex-wrap: wrap; gap: 8px; }}
.cat-chip {{
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 5px 11px;
  background: var(--recessed);
  border: 1px solid var(--hairline);
  border-radius: 6px;
  font-size: 0.8rem;
}}
.cat-name {{ color: var(--ink-secondary); font-weight: 500; }}
.cat-chip strong {{ color: var(--ink); font-weight: 700; }}

/* Pure-CSS Filter Bar */
.filter-bar {{
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-bottom: 14px;
}}
.filter-bar label {{
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 5px 10px;
  font-size: 0.78rem;
  font-weight: 600;
  color: var(--ink-secondary);
  background: var(--recessed);
  border: 1px solid var(--hairline);
  border-radius: 6px;
  user-select: none;
}}
.filter-bar label:hover {{ color: var(--ink); border-color: var(--accent); }}
#rf-all:checked ~ .filter-bar label[for="rf-all"],
#rf-critical:checked ~ .filter-bar label[for="rf-critical"],
#rf-high:checked ~ .filter-bar label[for="rf-high"],
#rf-medium:checked ~ .filter-bar label[for="rf-medium"],
#rf-low:checked ~ .filter-bar label[for="rf-low"],
#rf-clean:checked ~ .filter-bar label[for="rf-clean"],
#df-all:checked ~ .filter-bar label[for="df-all"],
#df-added:checked ~ .filter-bar label[for="df-added"],
#df-changed:checked ~ .filter-bar label[for="df-changed"],
#df-removed:checked ~ .filter-bar label[for="df-removed"],
#df-unchanged:checked ~ .filter-bar label[for="df-unchanged"] {{
  background: var(--accent-soft);
  color: var(--accent);
  border-color: var(--accent);
}}

/* Pure-CSS Row Filtering Rules */
#rf-critical:checked ~ .table-wrap tbody tr:not([data-risk="critical"]),
#rf-high:checked ~ .table-wrap tbody tr:not([data-risk="high"]),
#rf-medium:checked ~ .table-wrap tbody tr:not([data-risk="medium"]),
#rf-low:checked ~ .table-wrap tbody tr:not([data-risk="low"]),
#rf-clean:checked ~ .table-wrap tbody tr:not([data-risk="clean"]),
#df-added:checked ~ .table-wrap tbody tr:not([data-kind="added"]),
#df-changed:checked ~ .table-wrap tbody tr:not([data-kind="changed"]),
#df-removed:checked ~ .table-wrap tbody tr:not([data-kind="removed"]),
#df-unchanged:checked ~ .table-wrap tbody tr:not([data-kind="unchanged"]) {{
  display: none;
}}

/* Tables */
.table-wrap {{ overflow-x: auto; }}
table {{ width: 100%; border-collapse: collapse; font-size: 0.84rem; }}
th, td {{
  text-align: left;
  padding: 11px 10px;
  border-bottom: 1px solid var(--hairline-soft);
  vertical-align: top;
}}
th {{
  font-size: 0.74rem;
  font-weight: 600;
  color: var(--ink-muted);
  text-transform: uppercase;
  letter-spacing: 0.04em;
  border-bottom: 1px solid var(--hairline);
  white-space: nowrap;
}}
tbody tr:hover td {{ background: var(--row-hover); }}
.col-num {{ text-align: right; }}
.empty-row td, .empty-note {{ color: var(--ink-muted); font-size: 0.84rem; text-align: center; padding: 18px; }}

/* Semantic Dots & Restrained Status Indicators */
.dot {{
  display: inline-block;
  width: 7px;
  height: 7px;
  border-radius: 50%;
  flex-shrink: 0;
}}
.dot-crit {{ background: var(--crit); }}
.dot-high {{ background: var(--high); }}
.dot-warn {{ background: var(--warn); }}
.dot-low {{ background: var(--low); }}
.dot-safe {{ background: var(--safe); }}
.dot-accent {{ background: var(--accent); }}
.dot-muted {{ background: var(--ink-muted); }}

.sev, .sig {{
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 0.78rem;
  font-weight: 700;
  letter-spacing: 0.02em;
}}
.sev-critical {{ color: var(--crit); }}
.sev-high {{ color: var(--high); }}
.sev-medium {{ color: var(--warn); }}
.sev-low {{ color: var(--low); }}
.sev-clean {{ color: var(--safe); }}
.sig-ok {{ color: var(--safe); font-weight: 600; }}
.sig-bad {{ color: var(--crit); font-weight: 600; }}
.sig-na {{ color: var(--ink-muted); font-weight: 500; }}

.status-label {{
  display: inline-block;
  font-size: 0.74rem;
  font-weight: 700;
  letter-spacing: 0.03em;
  padding: 2px 7px;
  border-radius: 5px;
  border: 1px solid var(--hairline);
  background: var(--recessed);
}}
.diff-added {{ color: var(--warn); }}
.diff-changed {{ color: var(--crit); }}
.diff-removed {{ color: var(--accent); }}
.diff-unchanged {{ color: var(--ink-muted); }}

.tag {{
  display: inline-block;
  font-size: 0.75rem;
  font-weight: 600;
  color: var(--ink-secondary);
  background: var(--recessed);
  border: 1px solid var(--hairline);
  border-radius: 5px;
  padding: 2px 7px;
}}
.tag-muted {{ color: var(--ink-muted); font-size: 0.7rem; margin-left: 4px; }}

.entry-name {{ color: var(--ink); font-weight: 600; word-break: break-word; }}
.score, .loc, .pub {{ color: var(--ink-muted); font-size: 0.76rem; margin-top: 3px; word-break: break-word; }}
.loc {{ font-family: "Cascadia Code", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.75rem; }}

.cmd {{ margin-bottom: 6px; word-break: break-all; }}
.lbl-inline {{ color: var(--ink-muted); font-size: 0.76rem; font-weight: 600; }}
code {{
  font-family: "Cascadia Code", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.78rem;
  color: var(--ink);
  background: var(--code-bg);
  border: 1px solid var(--hairline-soft);
  padding: 1px 5px;
  border-radius: 4px;
}}
.hint {{ margin: 5px 0; font-size: 0.81rem; line-height: 1.42; }}
.hint-desc {{ color: var(--ink-secondary); }}
.mitre {{
  font-family: "Cascadia Code", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.72rem;
  font-weight: 600;
  color: var(--accent);
  background: var(--accent-soft);
  border: 1px solid var(--hairline);
  padding: 0 5px;
  border-radius: 4px;
}}
.delta {{ margin: 4px 0; font-size: 0.8rem; word-break: break-all; }}
.old {{ color: var(--crit); }}
.new {{ color: var(--safe); }}

details {{ margin-top: 7px; }}
summary {{
  cursor: pointer;
  color: var(--accent);
  font-size: 0.78rem;
  font-weight: 600;
  user-select: none;
}}
summary:hover {{ text-decoration: underline; }}
.kv {{
  display: grid;
  grid-template-columns: max-content 1fr;
  gap: 5px 14px;
  margin: 8px 0 0;
  padding: 8px 10px;
  background: var(--recessed);
  border: 1px solid var(--hairline-soft);
  border-radius: 6px;
  font-size: 0.78rem;
}}
.kv dt {{ color: var(--ink-muted); font-weight: 500; }}
.kv dd {{ margin: 0; word-break: break-all; }}

.warn-list {{ margin: 0; padding-left: 18px; font-size: 0.83rem; color: var(--ink-secondary); }}
.warn-list li {{ margin: 6px 0; }}

footer {{
  text-align: center;
  color: var(--ink-muted);
  font-size: 0.78rem;
  margin-top: 22px;
}}

/* Responsive breakpoints */
@media (max-width: 1020px) {{
  .kpi-strip {{ grid-template-columns: repeat(3, minmax(0, 1fr)); }}
  .kpi-strip-5 {{ grid-template-columns: repeat(3, minmax(0, 1fr)); }}
}}
@media (max-width: 640px) {{
  .container {{ padding: 14px; }}
  .kpi-strip, .kpi-strip-5 {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
  .topbar-meta {{ text-align: left; }}
  .meta-line {{ justify-content: flex-start; }}
}}

/* Print-ready stylesheet */
@media print {{
  .page, #pw-theme-dark:checked ~ .page, #pw-theme-auto:checked ~ .page {{
    --canvas: #FFFFFF;
    --surface: #FFFFFF;
    --recessed: #F8FAFC;
    --hairline: #CBD5E1;
    --hairline-soft: #E2E8F0;
    --ink: #0B1220;
    --ink-secondary: #334155;
    --ink-muted: #475569;
    --code-bg: #F8FAFC;
    --shadow: none;
  }}
  .theme-switch, .filter-bar {{ display: none !important; }}
  .container {{ max-width: none; padding: 0; }}
  .panel, .topbar, .meta-strip, .kpi-strip {{ break-inside: avoid; box-shadow: none; }}
  tr {{ break-inside: avoid; }}
}}
</style>
</head>
<body>
"#,
        csp = REPORT_CSP,
        title = escape_html(title),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::CollectorConfig;
    use crate::demo::{generate_demo_baseline, generate_demo_current};
    use crate::model::{CollectorWarning, FileEvidence, RiskHint, SignatureInfo};
    use crate::snapshot::diff_snapshots;
    use chrono::Utc;

    #[test]
    fn escapes_html_xss_payloads_and_strips_bidi_ansi_safely() {
        let evil = r#"<script>alert("xss")</script> & 'quoted'"#;
        let escaped = escape_html(evil);
        assert!(!escaped.contains("<script>"));
        assert_eq!(
            escaped,
            "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt; &amp; &#x27;quoted&#x27;"
        );

        let bidi_ansi = "name_\u{202E}gpj.exe\x1b]52;c;cHdu\x07\x1b[31m\0<img src=x>";
        let sanitized = escape_html(bidi_ansi);
        assert!(!sanitized.contains('\u{202E}'));
        assert!(!sanitized.contains('\x1b'));
        assert!(!sanitized.contains('\0'));
        assert!(!sanitized.contains("cHdu"));
        assert!(sanitized.contains("&lt;img src=x&gt;"));
        assert!(sanitized.contains("name_gpj.exe"));
    }

    #[test]
    fn renders_standalone_zero_js_aegis_html_for_snapshot_and_diff() {
        let cfg = CollectorConfig::default();
        let base = generate_demo_baseline(&cfg);
        let curr = generate_demo_current(&cfg);
        let diff = diff_snapshots(&base, &curr, false);

        let html = render_snapshot_html(&curr, Some(&diff));
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains(REPORT_CSP));
        assert!(!html.contains("script-src"));
        assert!(!html.contains("<script"));
        assert!(!html.contains("onerror="));
        assert!(!html.contains("onclick="));
        assert!(html.contains("pw-theme-dark"));
        assert!(html.contains("pw-theme-light"));
        assert!(html.contains("READ-ONLY AUDIT"));
        assert!(html.contains("Baseline Diff Summary"));
        assert!(html.contains("sethc.exe"));
        assert!(!html.contains("https://cdn.jsdelivr"));

        let diff_html = render_diff_html(&diff);
        assert!(diff_html.contains(REPORT_CSP));
        assert!(!diff_html.contains("<script"));
        assert!(diff_html.contains("READ-ONLY DIFF"));
        assert!(diff_html.contains("df-added"));
        assert!(diff_html.contains("df-changed"));
    }

    #[test]
    fn escapes_and_sanitizes_every_dynamic_field_in_html_report() {
        let payload = "</style><script>alert(1)</script>\"'<img src=x onerror=alert(2)>\u{202E}\x1b]52;c;AAAA\x07\0";
        let mut entry = PersistenceEntry::new(Category::RunKeys, payload, payload);
        entry.command = Some(payload.to_string());
        entry.arguments = Some(payload.to_string());
        entry.target_path = Some(payload.to_string());
        entry.evidence = Some(FileEvidence {
            path: payload.to_string(),
            exists: true,
            size_bytes: Some(1024),
            sha256: Some(payload.to_string()),
            created_at: None,
            modified_at: None,
            age_days: Some(1),
            signature: SignatureInfo {
                status: SignatureStatus::Error,
                publisher: Some(payload.to_string()),
                issuer: Some(payload.to_string()),
                is_microsoft: false,
                catalog_path: Some(payload.to_string()),
                error_detail: Some(payload.to_string()),
            },
        });
        entry.risk_hints.push(RiskHint::new(
            payload,
            RiskLevel::Critical,
            payload,
            payload,
            Some(payload),
        ));
        entry
            .metadata
            .insert(payload.to_string(), payload.to_string());

        let snap = ScanSnapshot::new(
            Utc::now(),
            payload,
            payload,
            payload,
            payload,
            vec![Category::RunKeys],
            vec![entry],
            vec![CollectorWarning {
                category: Category::RunKeys,
                location: payload.to_string(),
                message: payload.to_string(),
            }],
        );
        let empty = ScanSnapshot::new(
            Utc::now(),
            "base",
            "windows",
            "user",
            "live",
            vec![Category::RunKeys],
            vec![],
            vec![],
        );
        let diff = diff_snapshots(&empty, &snap, false);

        for doc in [
            render_snapshot_html(&snap, Some(&diff)),
            render_diff_html(&diff),
        ] {
            assert!(!doc.contains("<script>"));
            assert!(!doc.contains("<script "));
            assert!(!doc.contains("<img src=x"));
            // Verify zero event-handler attributes exist on any actual HTML tag.
            for tag in doc.split('<').skip(1) {
                let tag_head = tag.split('>').next().unwrap_or("");
                let lower = tag_head.to_ascii_lowercase();
                assert!(
                    !lower.contains("onerror=")
                        && !lower.contains("onload=")
                        && !lower.contains("onclick="),
                    "unexpected inline event handler on HTML tag: <{tag_head}>"
                );
            }
            assert!(!doc.contains('\u{202E}'));
            assert!(!doc.contains('\x1b'));
            assert!(!doc.contains('\0'));
            assert!(!doc.contains("AAAA"));
            assert!(doc.contains("&lt;/style&gt;&lt;script&gt;alert(1)&lt;/script&gt;"));
            assert!(doc.contains("&lt;img src=x onerror=alert(2)&gt;"));
        }
    }
}
