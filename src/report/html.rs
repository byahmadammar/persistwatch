//! Self-contained, offline-safe, XSS-escaped HTML security audit report
//! generator for both `ScanSnapshot` and `DiffReport` artifacts.

use std::fmt::Write;
use std::path::Path;

use crate::error::Result;
use crate::model::{Category, PersistenceEntry, ScanSnapshot, SignatureStatus};
use crate::safety::SAFETY_BANNER;
use crate::snapshot::{DiffKind, DiffReport};

/// Escapes HTML special characters to prevent XSS in generated reports.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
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
    let mut html = String::with_capacity(32 * 1024);
    let title = format!("PersistWatch Audit — {}", snapshot.hostname);
    write_html_head(&mut html, &title);

    let _ = writeln!(html, "<div class=\"container\">");
    let _ = writeln!(
        html,
        "<header class=\"hero\"><div><h1>PersistWatch v{}</h1><p class=\"subtitle\">Windows Persistence &amp; Autostart Security Audit Report</p></div><span class=\"pill ro\">READ-ONLY AUDIT</span></header>",
        escape_html(&snapshot.tool_version)
    );
    let _ = writeln!(
        html,
        "<div class=\"banner\">{}</div>",
        escape_html(SAFETY_BANNER)
    );

    // Metadata strip
    let _ = writeln!(html, "<section class=\"meta-grid\">");
    write_meta_item(&mut html, "Host", &snapshot.hostname);
    write_meta_item(&mut html, "OS", &snapshot.os);
    write_meta_item(&mut html, "User", &snapshot.username);
    write_meta_item(&mut html, "Mode", &snapshot.mode);
    write_meta_item(
        &mut html,
        "Captured (UTC)",
        &snapshot
            .captured_at
            .format("%Y-%m-%d %H:%M:%S UTC")
            .to_string(),
    );
    let _ = writeln!(html, "</section>");

    // Summary KPI cards
    let _ = writeln!(html, "<section class=\"cards\">");
    write_kpi_card(
        &mut html,
        "Total Entries",
        snapshot.summary.total_entries,
        "neutral",
    );
    write_kpi_card(&mut html, "Critical", snapshot.summary.critical, "critical");
    write_kpi_card(&mut html, "High", snapshot.summary.high, "high");
    write_kpi_card(&mut html, "Medium", snapshot.summary.medium, "medium");
    write_kpi_card(&mut html, "Low", snapshot.summary.low, "low");
    write_kpi_card(&mut html, "Clean", snapshot.summary.clean, "clean");
    write_kpi_card(
        &mut html,
        "Unsigned / Untrusted",
        snapshot.summary.unsigned_or_untrusted,
        "high",
    );
    write_kpi_card(
        &mut html,
        "Missing Files",
        snapshot.summary.missing_files,
        "medium",
    );
    let _ = writeln!(html, "</section>");

    // Optional Baseline Diff Summary & Table
    if let Some(d) = diff {
        write_diff_section(&mut html, d, false);
    }

    // Category Breakdown pills
    let _ = writeln!(
        html,
        "<section class=\"panel\"><h2>Category Breakdown</h2><div class=\"cat-grid\">"
    );
    for cat in Category::all() {
        let count = snapshot
            .summary
            .by_category
            .get(cat.cli_name())
            .copied()
            .unwrap_or(0);
        let _ = writeln!(
            html,
            "<div class=\"cat-chip\"><span>{}</span><strong>{count}</strong></div>",
            escape_html(cat.display_name())
        );
    }
    let _ = writeln!(html, "</div></section>");

    // Interactive Filter Bar
    let _ = writeln!(
        html,
        r#"<section class="panel">
<h2>Discovered Persistence Entries</h2>
<div class="filters">
  <input id="pw-search" type="search" placeholder="Filter by name, path, command, SHA-256, publisher, MITRE..." aria-label="Search entries">
  <select id="pw-cat" aria-label="Filter by category">
    <option value="">All Categories</option>
    <option value="run-keys">Run / RunOnce Keys</option>
    <option value="startup">Startup Folders</option>
    <option value="tasks">Scheduled Tasks</option>
    <option value="services">Auto-Start Services</option>
    <option value="winlogon">Winlogon</option>
    <option value="ifeo">IFEO</option>
    <option value="extensions">Browser Extensions</option>
  </select>
  <select id="pw-risk" aria-label="Filter by risk">
    <option value="">All Risk Levels</option>
    <option value="critical">CRITICAL</option>
    <option value="high">HIGH</option>
    <option value="medium">MEDIUM</option>
    <option value="low">LOW</option>
    <option value="clean">CLEAN</option>
  </select>
  <span id="pw-count" class="count-label"></span>
</div>
<div class="table-wrap">
<table id="pw-table">
<thead>
  <tr>
    <th>Risk</th>
    <th>Category</th>
    <th>Entry &amp; Location</th>
    <th>Signature / Publisher</th>
    <th>Age</th>
    <th>Details &amp; Risk Hints</th>
  </tr>
</thead>
<tbody>"#
    );

    for entry in &snapshot.entries {
        write_entry_html_row(&mut html, entry);
    }

    let _ = writeln!(html, "</tbody></table></div></section>");

    // Warnings section
    if !snapshot.warnings.is_empty() {
        let _ = writeln!(
            html,
            "<section class=\"panel\"><h2>Collector Warnings ({})</h2><ul class=\"warn-list\">",
            snapshot.warnings.len()
        );
        for w in &snapshot.warnings {
            let _ = writeln!(
                html,
                "<li><strong>{}</strong> (<code>{}</code>): {}</li>",
                escape_html(w.category.display_name()),
                escape_html(&w.location),
                escape_html(&w.message)
            );
        }
        let _ = writeln!(html, "</ul></section>");
    }

    let _ = writeln!(
        html,
        "<footer>Generated by PersistWatch v{} in strict read-only mode. Offline-safe standalone report.</footer></div>",
        escape_html(&snapshot.tool_version)
    );
    write_filter_script(&mut html);
    let _ = writeln!(html, "</body></html>");
    html
}

/// Renders a standalone HTML report exclusively for a `DiffReport`.
pub fn render_diff_html(diff: &DiffReport) -> String {
    let mut html = String::with_capacity(24 * 1024);
    let title = format!("PersistWatch Baseline Diff — {}", diff.current_hostname);
    write_html_head(&mut html, &title);

    let _ = writeln!(html, "<div class=\"container\">");
    let _ = writeln!(
        html,
        "<header class=\"hero\"><div><h1>PersistWatch v{}</h1><p class=\"subtitle\">Baseline Snapshot Comparison &amp; Drift Report</p></div><span class=\"pill ro\">READ-ONLY DIFF</span></header>",
        escape_html(&diff.tool_version)
    );
    let _ = writeln!(
        html,
        "<div class=\"banner\">{}</div>",
        escape_html(SAFETY_BANNER)
    );

    let _ = writeln!(html, "<section class=\"meta-grid\">");
    write_meta_item(&mut html, "Baseline Host", &diff.baseline_hostname);
    write_meta_item(
        &mut html,
        "Baseline Time",
        &diff
            .baseline_captured_at
            .format("%Y-%m-%d %H:%M:%S UTC")
            .to_string(),
    );
    write_meta_item(&mut html, "Current Host", &diff.current_hostname);
    write_meta_item(
        &mut html,
        "Current Time",
        &diff
            .current_captured_at
            .format("%Y-%m-%d %H:%M:%S UTC")
            .to_string(),
    );
    let _ = writeln!(html, "</section>");

    write_diff_section(&mut html, diff, true);

    let _ = writeln!(
        html,
        "<footer>Generated by PersistWatch v{} in strict read-only mode. Offline-safe standalone diff report.</footer></div>",
        escape_html(&diff.tool_version)
    );
    write_diff_filter_script(&mut html);
    let _ = writeln!(html, "</body></html>");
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

fn write_diff_section(html: &mut String, diff: &DiffReport, interactive: bool) {
    let _ = writeln!(
        html,
        "<section class=\"panel\"><h2>Baseline Diff Summary</h2>"
    );
    let _ = writeln!(html, "<div class=\"cards\">");
    write_kpi_card(html, "Added (+)", diff.summary.added, "high");
    write_kpi_card(html, "Changed (~)", diff.summary.changed, "critical");
    write_kpi_card(html, "Removed (-)", diff.summary.removed, "low");
    write_kpi_card(html, "Unchanged (=)", diff.summary.unchanged, "clean");
    write_kpi_card(
        html,
        "High / Critical Changes",
        diff.summary.high_or_critical_changes,
        "critical",
    );
    let _ = writeln!(html, "</div>");

    if diff.items.is_empty() {
        let _ = writeln!(
            html,
            "<p class=\"muted\">No changes detected compared to baseline.</p>"
        );
    } else {
        if interactive {
            let _ = writeln!(
                html,
                r#"<div class="filters">
  <input id="pw-diff-search" type="search" placeholder="Filter diff items by name, location, delta, hint..." aria-label="Search diff items">
  <select id="pw-diff-kind" aria-label="Filter by change type">
    <option value="">All Change Types</option>
    <option value="added">ADDED (+)</option>
    <option value="changed">CHANGED (~)</option>
    <option value="removed">REMOVED (-)</option>
    <option value="unchanged">UNCHANGED (=)</option>
  </select>
  <select id="pw-diff-risk" aria-label="Filter diff by risk">
    <option value="">All Risk Levels</option>
    <option value="critical">CRITICAL</option>
    <option value="high">HIGH</option>
    <option value="medium">MEDIUM</option>
    <option value="low">LOW</option>
    <option value="clean">CLEAN</option>
  </select>
  <span id="pw-diff-count" class="count-label"></span>
</div>"#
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
                "<tr data-kind=\"{diff_kind_val}\" data-risk=\"{}\"><td><span class=\"pill {diff_cls}\">{} {}</span></td><td><span class=\"pill risk-{}\">{}</span></td><td>{}</td><td><strong>{}</strong><div class=\"loc\">{}</div></td><td>",
                item.effective_risk.css_class(),
                escape_html(item.kind.symbol()),
                escape_html(item.kind.label()),
                item.effective_risk.css_class(),
                item.effective_risk.label(),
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
                    "<div class=\"hint\"><span class=\"pill risk-{}\">{}</span> <strong>{}</strong> — {}</div>",
                    hint.severity.css_class(),
                    hint.severity.label(),
                    escape_html(&hint.title),
                    escape_html(&hint.description)
                );
            }
            let _ = writeln!(html, "</td></tr>");
        }
        let _ = writeln!(html, "</tbody></table></div>");
    }
    let _ = writeln!(html, "</section>");
}

fn write_entry_html_row(html: &mut String, entry: &PersistenceEntry) {
    let sig_status = entry
        .signature_status()
        .unwrap_or(SignatureStatus::NotApplicable);
    let sig_cls = if sig_status.is_trusted() {
        "sig-ok"
    } else if sig_status.is_concerning() {
        "sig-bad"
    } else {
        "sig-na"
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
        "<td><span class=\"pill risk-{}\">{}</span><div class=\"score\">Score {}/100</div></td>",
        entry.risk_level.css_class(),
        entry.risk_level.label(),
        entry.risk_score
    );
    let _ = writeln!(
        html,
        "<td><span class=\"cat-tag\">{}</span></td>",
        escape_html(entry.category.short_label())
    );
    let _ = writeln!(
        html,
        "<td><strong>{}</strong>{}<div class=\"loc\">{}</div></td>",
        escape_html(&entry.name),
        if entry.enabled {
            ""
        } else {
            " <span class=\"pill sig-na\">DISABLED</span>"
        },
        escape_html(&entry.location)
    );
    let _ = writeln!(
        html,
        "<td><span class=\"pill {sig_cls}\">{}</span><div class=\"pub\">{}</div></td>",
        escape_html(sig_status.label()),
        escape_html(publisher)
    );
    let _ = writeln!(html, "<td>{}</td>", escape_html(&age));

    let _ = writeln!(html, "<td>");
    if let Some(cmd) = &entry.command {
        let _ = writeln!(
            html,
            "<div class=\"cmd\"><code>{}</code></div>",
            escape_html(cmd)
        );
    }
    for hint in &entry.risk_hints {
        let mitre = hint.mitre_attack.as_deref().map_or_else(String::new, |m| {
            format!(" <span class=\"mitre\">{}</span>", escape_html(m))
        });
        let _ = writeln!(
            html,
            "<div class=\"hint\"><span class=\"pill risk-{}\">{}</span>{} <strong>{}</strong> — {}</div>",
            hint.severity.css_class(),
            hint.severity.label(),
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

fn write_meta_item(html: &mut String, label: &str, val: &str) {
    let _ = writeln!(
        html,
        "<div class=\"meta-item\"><span>{}</span><strong>{}</strong></div>",
        escape_html(label),
        escape_html(val)
    );
}

fn write_kpi_card(html: &mut String, label: &str, value: usize, tone: &str) {
    let _ = writeln!(
        html,
        "<div class=\"card tone-{tone}\"><div class=\"kpi-val\">{value}</div><div class=\"kpi-lbl\">{}</div></div>",
        escape_html(label)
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
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline';">
<title>{}</title>
<style>
:root {{
  --bg: #0b1120;
  --surface: #111827;
  --surface-2: #1f2937;
  --border: #2b3648;
  --text: #e5e7eb;
  --muted: #94a3b8;
  --accent: #38bdf8;
  --crit: #ef4444;
  --high: #f97316;
  --med: #eab308;
  --low: #3b82f6;
  --clean: #22c55e;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.45;
}}
.container {{ max-width: 1400px; margin: 0 auto; padding: 24px; }}
.hero {{ display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; margin-bottom: 14px; }}
.hero h1 {{ margin: 0; font-size: 1.7rem; color: #f8fafc; }}
.subtitle {{ margin: 4px 0 0; color: var(--muted); font-size: 0.95rem; }}
.banner {{
  background: rgba(56, 189, 248, 0.1);
  border: 1px solid rgba(56, 189, 248, 0.35);
  border-radius: 8px;
  padding: 10px 14px;
  font-size: 0.88rem;
  color: #bae6fd;
  margin-bottom: 18px;
}}
.meta-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 10px; margin-bottom: 18px; }}
.meta-item {{ background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; }}
.meta-item span {{ display: block; font-size: 0.75rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }}
.meta-item strong {{ font-size: 0.92rem; color: #f1f5f9; word-break: break-word; }}
.cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(135px, 1fr)); gap: 10px; margin-bottom: 20px; }}
.card {{ background: var(--surface); border: 1px solid var(--border); border-top: 3px solid var(--border); border-radius: 8px; padding: 12px; }}
.card.tone-critical {{ border-top-color: var(--crit); }}
.card.tone-high {{ border-top-color: var(--high); }}
.card.tone-medium {{ border-top-color: var(--med); }}
.card.tone-low {{ border-top-color: var(--low); }}
.card.tone-clean {{ border-top-color: var(--clean); }}
.card.tone-neutral {{ border-top-color: var(--accent); }}
.kpi-val {{ font-size: 1.55rem; font-weight: 700; color: #f8fafc; }}
.kpi-lbl {{ font-size: 0.8rem; color: var(--muted); margin-top: 2px; }}
.panel {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 18px; margin-bottom: 20px; }}
.panel h2 {{ margin: 0 0 14px; font-size: 1.15rem; color: #f8fafc; }}
.cat-grid {{ display: flex; flex-wrap: wrap; gap: 8px; }}
.cat-chip {{ background: var(--surface-2); border: 1px solid var(--border); border-radius: 999px; padding: 6px 12px; font-size: 0.85rem; display: flex; gap: 8px; align-items: center; }}
.filters {{ display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 14px; }}
.filters input, .filters select {{
  background: var(--surface-2); color: var(--text); border: 1px solid var(--border);
  border-radius: 6px; padding: 8px 10px; font-size: 0.9rem;
}}
.filters input {{ flex: 1 1 280px; }}
.count-label {{ color: var(--muted); font-size: 0.85rem; margin-left: auto; }}
.table-wrap {{ overflow-x: auto; }}
table {{ width: 100%; border-collapse: collapse; font-size: 0.88rem; }}
th, td {{ text-align: left; padding: 10px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
th {{ color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; background: rgba(255,255,255,0.02); }}
tr:hover td {{ background: rgba(255,255,255,0.02); }}
.pill {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.74rem; font-weight: 700; letter-spacing: 0.03em; }}
.pill.ro {{ background: rgba(34, 197, 94, 0.16); color: #86efac; border: 1px solid rgba(34, 197, 94, 0.4); }}
.pill.risk-critical {{ background: rgba(239, 68, 68, 0.2); color: #fca5a5; }}
.pill.risk-high {{ background: rgba(249, 115, 22, 0.2); color: #fdba74; }}
.pill.risk-medium {{ background: rgba(234, 179, 8, 0.2); color: #fde047; }}
.pill.risk-low {{ background: rgba(59, 130, 246, 0.2); color: #93c5fd; }}
.pill.risk-clean {{ background: rgba(34, 197, 94, 0.18); color: #86efac; }}
.pill.sig-ok {{ background: rgba(34, 197, 94, 0.18); color: #86efac; }}
.pill.sig-bad {{ background: rgba(239, 68, 68, 0.2); color: #fca5a5; }}
.pill.sig-na {{ background: rgba(148, 163, 184, 0.2); color: #cbd5e1; }}
.pill.diff-added {{ background: rgba(249, 115, 22, 0.2); color: #fdba74; }}
.pill.diff-changed {{ background: rgba(239, 68, 68, 0.2); color: #fca5a5; }}
.pill.diff-removed {{ background: rgba(59, 130, 246, 0.2); color: #93c5fd; }}
.pill.diff-unchanged {{ background: rgba(148, 163, 184, 0.18); color: #cbd5e1; }}
.cat-tag {{ background: var(--surface-2); border: 1px solid var(--border); padding: 2px 7px; border-radius: 4px; font-size: 0.78rem; }}
.score, .loc, .pub {{ color: var(--muted); font-size: 0.78rem; margin-top: 3px; word-break: break-all; }}
.cmd {{ margin-bottom: 6px; word-break: break-all; }}
code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.82rem; color: #e2e8f0; background: rgba(15, 23, 42, 0.8); padding: 1px 4px; border-radius: 4px; }}
.hint {{ margin: 4px 0; font-size: 0.83rem; }}
.mitre {{ font-family: ui-monospace, monospace; font-size: 0.74rem; color: #7dd3fc; background: rgba(56, 189, 248, 0.12); padding: 1px 5px; border-radius: 4px; }}
.delta {{ margin: 4px 0; font-size: 0.82rem; word-break: break-all; }}
.old {{ color: #fca5a5; }}
.new {{ color: #86efac; }}
details {{ margin-top: 6px; }}
summary {{ cursor: pointer; color: var(--accent); font-size: 0.8rem; }}
.kv {{ display: grid; grid-template-columns: max-content 1fr; gap: 4px 12px; margin: 8px 0 0; font-size: 0.8rem; }}
.kv dt {{ color: var(--muted); }}
.kv dd {{ margin: 0; word-break: break-all; }}
.warn-list {{ margin: 0; padding-left: 20px; font-size: 0.86rem; color: #fde68a; }}
.muted {{ color: var(--muted); }}
footer {{ text-align: center; color: var(--muted); font-size: 0.8rem; margin-top: 24px; }}
</style>
</head>
<body>
"#,
        escape_html(title)
    );
}

fn write_filter_script(html: &mut String) {
    let _ = writeln!(
        html,
        r"<script>
(function() {{
  const searchEl = document.getElementById('pw-search');
  const catEl = document.getElementById('pw-cat');
  const riskEl = document.getElementById('pw-risk');
  const countEl = document.getElementById('pw-count');
  const rows = Array.from(document.querySelectorAll('#pw-table tbody tr'));
  function applyFilters() {{
    const q = (searchEl.value || '').toLowerCase().trim();
    const cat = catEl.value;
    const risk = riskEl.value;
    let shown = 0;
    for (const row of rows) {{
      const matchCat = !cat || row.dataset.cat === cat;
      const matchRisk = !risk || row.dataset.risk === risk;
      const matchText = !q || row.textContent.toLowerCase().includes(q);
      const visible = matchCat && matchRisk && matchText;
      row.style.display = visible ? '' : 'none';
      if (visible) shown++;
    }}
    countEl.textContent = 'Showing ' + shown + ' of ' + rows.length + ' entries';
  }}
  searchEl.addEventListener('input', applyFilters);
  catEl.addEventListener('change', applyFilters);
  riskEl.addEventListener('change', applyFilters);
  applyFilters();
}})();
</script>"
    );
}

fn write_diff_filter_script(html: &mut String) {
    let _ = writeln!(
        html,
        r"<script>
(function() {{
  const searchEl = document.getElementById('pw-diff-search');
  const kindEl = document.getElementById('pw-diff-kind');
  const riskEl = document.getElementById('pw-diff-risk');
  const countEl = document.getElementById('pw-diff-count');
  const table = document.getElementById('pw-diff-table');
  if (!searchEl || !kindEl || !riskEl || !countEl || !table) return;
  const rows = Array.from(table.querySelectorAll('tbody tr'));
  function applyFilters() {{
    const q = (searchEl.value || '').toLowerCase().trim();
    const kind = kindEl.value;
    const risk = riskEl.value;
    let shown = 0;
    for (const row of rows) {{
      const matchKind = !kind || row.dataset.kind === kind;
      const matchRisk = !risk || row.dataset.risk === risk;
      const matchText = !q || row.textContent.toLowerCase().includes(q);
      const visible = matchKind && matchRisk && matchText;
      row.style.display = visible ? '' : 'none';
      if (visible) shown++;
    }}
    countEl.textContent = 'Showing ' + shown + ' of ' + rows.length + ' changes';
  }}
  searchEl.addEventListener('input', applyFilters);
  kindEl.addEventListener('change', applyFilters);
  riskEl.addEventListener('change', applyFilters);
  applyFilters();
}})();
</script>"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::CollectorConfig;
    use crate::demo::{generate_demo_baseline, generate_demo_current};
    use crate::snapshot::diff_snapshots;

    #[test]
    fn escapes_html_xss_payloads_safely() {
        let evil = r#"<script>alert("xss")</script> & 'quoted'"#;
        let escaped = escape_html(evil);
        assert!(!escaped.contains("<script>"));
        assert_eq!(
            escaped,
            "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt; &amp; &#x27;quoted&#x27;"
        );
    }

    #[test]
    fn renders_standalone_html_for_snapshot_and_diff() {
        let cfg = CollectorConfig::default();
        let base = generate_demo_baseline(&cfg);
        let curr = generate_demo_current(&cfg);
        let diff = diff_snapshots(&base, &curr, false);

        let html = render_snapshot_html(&curr, Some(&diff));
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("Content-Security-Policy"));
        assert!(html.contains("default-src 'none'"));
        assert!(html.contains("READ-ONLY AUDIT"));
        assert!(html.contains("Baseline Diff Summary"));
        assert!(html.contains("sethc.exe"));
        assert!(!html.contains("https://cdn.jsdelivr"));

        let diff_html = render_diff_html(&diff);
        assert!(diff_html.contains("Content-Security-Policy"));
        assert!(diff_html.contains("pw-diff-search"));
        assert!(diff_html.contains("pw-diff-kind"));
    }
}
