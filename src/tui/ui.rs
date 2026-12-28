//! Ratatui rendering layout for `PersistWatch`'s interactive security dashboard.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table, Tabs, Wrap};
use ratatui::Frame;

use crate::model::{Category, RiskLevel, SignatureStatus};
use crate::snapshot::DiffKind;
use crate::tui::app::{DisplayRow, TuiApp};

/// Renders the entire `PersistWatch` dashboard onto `frame`.
pub fn render(frame: &mut Frame, app: &mut TuiApp) {
    let area = frame.area();

    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4), // Header + KPI bar
            Constraint::Length(3), // Category tabs
            Constraint::Length(3), // Filter / Search bar
            Constraint::Min(10),   // Main table + inspector
            Constraint::Length(1), // Footer keybindings
        ])
        .split(area);

    render_header(frame, app, outer[0]);
    render_tabs(frame, app, outer[1]);
    render_filter_bar(frame, app, outer[2]);
    render_main_split(frame, app, outer[3]);
    render_footer(frame, app, outer[4]);

    if app.show_help {
        render_help_modal(frame, area);
    } else if app.show_warnings {
        render_warnings_modal(frame, app, area);
    }
}

fn render_header(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let s = &app.snapshot;
    let sum = &s.summary;

    let line1 = Line::from(vec![
        Span::styled(
            format!(" PersistWatch v{} ", s.tool_version),
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        Span::styled(
            " READ-ONLY ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(
            "  Host: {}  |  OS: {}  |  Mode: {}  |  Captured: {}",
            s.hostname,
            s.os,
            s.mode,
            s.captured_at.format("%Y-%m-%d %H:%M UTC")
        )),
    ]);

    let mut line2_spans = vec![
        Span::raw(format!(" Entries: {}  ", sum.total_entries)),
        Span::styled(
            format!("CRIT:{} ", sum.critical),
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("HIGH:{} ", sum.high),
            Style::default()
                .fg(Color::LightRed)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("MED:{} ", sum.medium),
            Style::default().fg(Color::Yellow),
        ),
        Span::styled(
            format!("LOW:{} ", sum.low),
            Style::default().fg(Color::Blue),
        ),
        Span::styled(
            format!("CLEAN:{} ", sum.clean),
            Style::default().fg(Color::Green),
        ),
        Span::styled(
            format!("| Unsigned/Bad:{} ", sum.unsigned_or_untrusted),
            Style::default().fg(Color::Magenta),
        ),
        Span::styled(
            format!("| Warn:{} ", sum.warning_count),
            Style::default().fg(Color::DarkGray),
        ),
    ];

    if let Some(d) = &app.diff {
        line2_spans.push(Span::raw(" | Diff: "));
        line2_spans.push(Span::styled(
            format!("+{} ", d.summary.added),
            Style::default()
                .fg(Color::LightRed)
                .add_modifier(Modifier::BOLD),
        ));
        line2_spans.push(Span::styled(
            format!("~{} ", d.summary.changed),
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        ));
        line2_spans.push(Span::styled(
            format!("-{}", d.summary.removed),
            Style::default().fg(Color::Cyan),
        ));
    }

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray));
    let header = Paragraph::new(vec![line1, Line::from(line2_spans)]).block(block);
    frame.render_widget(header, area);
}

fn render_tabs(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let mut titles: Vec<Line> = Vec::with_capacity(Category::all().len() + 1);
    titles.push(Line::from(format!("1:All ({})", app.tab_count(0))));
    for (idx, cat) in Category::all().iter().enumerate() {
        let tab_num = idx + 2;
        let count = app.tab_count(idx + 1);
        titles.push(Line::from(format!(
            "{tab_num}:{} ({count})",
            cat.short_label()
        )));
    }

    let tabs = Tabs::new(titles)
        .select(app.selected_tab)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Persistence Categories ")
                .border_style(Style::default().fg(Color::DarkGray)),
        )
        .style(Style::default().fg(Color::Gray))
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
        );
    frame.render_widget(tabs, area);
}

fn render_filter_bar(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let search_style = if app.search_active {
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::White)
    };

    let search_text = if app.search_active {
        format!("Search: {}_", app.search_query)
    } else if app.search_query.is_empty() {
        "Search: (press /)".to_string()
    } else {
        format!("Search: {}", app.search_query)
    };

    let mut spans = vec![
        Span::styled(format!(" {search_text} "), search_style),
        Span::raw(" | "),
        Span::styled(
            format!("MinRisk:{}", app.min_risk.label()),
            risk_style(app.min_risk),
        ),
        Span::raw(" | "),
        Span::styled(
            format!(
                "UnsignedOnly:{}",
                if app.only_unsigned { "ON" } else { "off" }
            ),
            if app.only_unsigned {
                Style::default()
                    .fg(Color::Magenta)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::DarkGray)
            },
        ),
    ];

    if app.diff.is_some() {
        spans.push(Span::raw(" | "));
        spans.push(Span::styled(
            format!(
                "DiffOnly:{}",
                if app.only_diff_changes { "ON" } else { "off" }
            ),
            if app.only_diff_changes {
                Style::default()
                    .fg(Color::LightRed)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::DarkGray)
            },
        ));
    }

    spans.push(Span::raw(" | "));
    spans.push(Span::styled(
        format!("Sort:{}", app.sort_mode.label()),
        Style::default().fg(Color::Cyan),
    ));
    spans.push(Span::raw(format!(
        "  ({}/{})",
        app.visible_count(),
        app.total_rows()
    )));

    let bar = Paragraph::new(Line::from(spans)).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(if app.search_active {
                Style::default().fg(Color::Yellow)
            } else {
                Style::default().fg(Color::DarkGray)
            }),
    );
    frame.render_widget(bar, area);
}

fn render_main_split(frame: &mut Frame, app: &mut TuiApp, area: Rect) {
    let chunks = if area.width >= 108 {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(57), Constraint::Percentage(43)])
            .split(area)
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
            .split(area)
    };

    render_entries_table(frame, app, chunks[0]);
    render_inspector(frame, app, chunks[1]);
}

fn render_entries_table(frame: &mut Frame, app: &mut TuiApp, area: Rect) {
    let has_diff = app.diff.is_some();

    let header_cells: Vec<Cell> = if has_diff {
        vec![
            Cell::from("Δ"),
            Cell::from("Risk"),
            Cell::from("Category"),
            Cell::from("Name"),
            Cell::from("Signature"),
            Cell::from("Age"),
        ]
    } else {
        vec![
            Cell::from("Risk"),
            Cell::from("Category"),
            Cell::from("Name"),
            Cell::from("Signature"),
            Cell::from("Age"),
            Cell::from("Publisher"),
        ]
    };

    let header = Row::new(header_cells)
        .style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )
        .bottom_margin(1);

    let rows: Vec<Row> = app
        .visible_rows()
        .into_iter()
        .map(|row| build_table_row(row, has_diff))
        .collect();

    let widths: Vec<Constraint> = if has_diff {
        vec![
            Constraint::Length(3),
            Constraint::Length(8),
            Constraint::Length(10),
            Constraint::Min(18),
            Constraint::Length(13),
            Constraint::Length(6),
        ]
    } else {
        vec![
            Constraint::Length(8),
            Constraint::Length(10),
            Constraint::Min(16),
            Constraint::Length(13),
            Constraint::Length(6),
            Constraint::Length(18),
        ]
    };

    let table = Table::new(rows, widths)
        .header(header)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" Entries ({}) ", app.visible_count()))
                .border_style(Style::default().fg(Color::DarkGray)),
        )
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");

    frame.render_stateful_widget(table, area, &mut app.table_state);
}

fn build_table_row(row: &DisplayRow, has_diff: bool) -> Row<'static> {
    let sig = row
        .entry
        .signature_status()
        .unwrap_or(SignatureStatus::NotApplicable);
    let age = row
        .entry
        .age_days()
        .map_or_else(|| "-".to_string(), |d| format!("{d}d"));
    let publisher = row.entry.publisher().unwrap_or("-").to_string();

    if has_diff {
        let diff_cell = match row.diff_kind() {
            Some(DiffKind::Added) => Cell::from("+").style(Style::default().fg(Color::LightRed)),
            Some(DiffKind::Changed) => Cell::from("~").style(Style::default().fg(Color::Red)),
            Some(DiffKind::Removed) => Cell::from("-").style(Style::default().fg(Color::Cyan)),
            _ => Cell::from(" ").style(Style::default().fg(Color::DarkGray)),
        };
        Row::new(vec![
            diff_cell,
            Cell::from(row.effective_risk.label()).style(risk_style(row.effective_risk)),
            Cell::from(row.entry.category.short_label()),
            Cell::from(row.entry.name.clone()),
            Cell::from(sig.label()).style(sig_style(sig)),
            Cell::from(age),
        ])
    } else {
        Row::new(vec![
            Cell::from(row.effective_risk.label()).style(risk_style(row.effective_risk)),
            Cell::from(row.entry.category.short_label()),
            Cell::from(row.entry.name.clone()),
            Cell::from(sig.label()).style(sig_style(sig)),
            Cell::from(age),
            Cell::from(publisher),
        ])
    }
}

fn render_inspector(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let block = Block::default()
        .borders(Borders::ALL)
        .title(" Forensic Inspector (J/K scroll) ")
        .border_style(Style::default().fg(Color::DarkGray));

    let Some(row) = app.selected_row() else {
        let empty = Paragraph::new("No persistence entry selected.\nPress Esc to clear filters.")
            .block(block)
            .style(Style::default().fg(Color::DarkGray));
        frame.render_widget(empty, area);
        return;
    };

    let e = &row.entry;
    let mut lines: Vec<Line> = Vec::new();

    lines.push(Line::from(vec![
        Span::styled(
            format!(" {} ", row.effective_risk.label()),
            risk_badge_style(row.effective_risk),
        ),
        Span::raw(" "),
        Span::styled(
            e.name.clone(),
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("  (Score {}/100)", e.risk_score),
            Style::default().fg(Color::DarkGray),
        ),
    ]));

    if let Some(d) = &row.diff {
        lines.push(Line::from(vec![
            Span::styled("Diff Status: ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                format!("{} {}", d.kind.symbol(), d.kind.label()),
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
        ]));
    }

    lines.push(kv_line("Category", e.category.display_name()));
    lines.push(kv_line(
        "Enabled",
        if e.enabled { "Yes" } else { "No (Disabled)" },
    ));
    lines.push(kv_line("Location", &e.location));

    if let Some(cmd) = &e.command {
        lines.push(kv_line("Command", cmd));
    }
    if let Some(target) = &e.target_path {
        lines.push(kv_line("Target Path", target));
    }

    // Verification evidence section
    if let Some(ev) = &e.evidence {
        lines.push(Line::from(""));
        lines.push(section_header("Authenticode & File Evidence"));
        lines.push(Line::from(vec![
            Span::styled("Signature: ", Style::default().fg(Color::DarkGray)),
            Span::styled(ev.signature.status.label(), sig_style(ev.signature.status)),
        ]));
        if let Some(pub_name) = &ev.signature.publisher {
            lines.push(kv_line("Publisher", pub_name));
        }
        if let Some(issuer) = &ev.signature.issuer {
            lines.push(kv_line("Issuer", issuer));
        }
        if let Some(sha) = &ev.sha256 {
            lines.push(kv_line("SHA-256", sha));
        }
        if let Some(sz) = ev.size_bytes {
            lines.push(kv_line("File Size", &format!("{sz} bytes")));
        }
        if let Some(age) = ev.age_days {
            lines.push(kv_line("File Age", &format!("{age} days")));
        }
        if let Some(m) = ev.modified_at {
            lines.push(kv_line(
                "Modified",
                &m.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
            ));
        }
        if let Some(cat) = &ev.signature.catalog_path {
            lines.push(kv_line("Catalog", cat));
        }
    }

    // Diff field changes section
    if let Some(d) = &row.diff {
        if !d.field_changes.is_empty() || !d.diff_risk_hints.is_empty() {
            lines.push(Line::from(""));
            lines.push(section_header("Baseline Drift & Diff Hints"));
            for fc in &d.field_changes {
                let before = fc.before.as_deref().unwrap_or("<none>");
                let after = fc.after.as_deref().unwrap_or("<none>");
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("Δ {}: ", fc.field),
                        Style::default().fg(Color::Yellow),
                    ),
                    Span::styled(before.to_string(), Style::default().fg(Color::Red)),
                    Span::raw(" → "),
                    Span::styled(after.to_string(), Style::default().fg(Color::Green)),
                ]));
            }
            for h in &d.diff_risk_hints {
                lines.push(Line::from(vec![
                    Span::styled(format!("[{}] ", h.severity.label()), risk_style(h.severity)),
                    Span::styled(
                        h.title.clone(),
                        Style::default().add_modifier(Modifier::BOLD),
                    ),
                ]));
                lines.push(Line::from(Span::styled(
                    format!("  {}", h.description),
                    Style::default().fg(Color::Gray),
                )));
            }
        }
    }

    // Risk hints section
    if !e.risk_hints.is_empty() {
        lines.push(Line::from(""));
        lines.push(section_header("Risk Hints"));
        for hint in &e.risk_hints {
            let mitre = hint
                .mitre_attack
                .as_deref()
                .map_or_else(String::new, |m| format!(" [{m}]"));
            lines.push(Line::from(vec![
                Span::styled(
                    format!("[{}]{mitre} ", hint.severity.label()),
                    risk_style(hint.severity),
                ),
                Span::styled(
                    hint.title.clone(),
                    Style::default().add_modifier(Modifier::BOLD),
                ),
            ]));
            lines.push(Line::from(Span::styled(
                format!("  {}", hint.description),
                Style::default().fg(Color::Gray),
            )));
        }
    }

    // Category metadata section
    if !e.metadata.is_empty() {
        lines.push(Line::from(""));
        lines.push(section_header("Metadata"));
        for (k, v) in &e.metadata {
            lines.push(kv_line(k, v));
        }
    }

    let detail = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: false })
        .scroll((app.detail_scroll, 0));
    frame.render_widget(detail, area);
}

fn render_footer(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let diff_hint = if app.diff.is_some() {
        " | d:DiffOnly"
    } else {
        ""
    };
    let text = format!(
        " ↑↓/jk:Move | Tab/1-8:Category | /:Search | r:Risk | u:Unsigned{diff_hint} | s:Sort | J/K:Scroll | w:Warnings | ?:Help | q:Quit"
    );
    let footer = Paragraph::new(text).style(Style::default().fg(Color::Black).bg(Color::Gray));
    frame.render_widget(footer, area);
}

fn render_help_modal(frame: &mut Frame, area: Rect) {
    let popup = centered_rect(64, 65, area);
    frame.render_widget(Clear, popup);
    let lines = vec![
        Line::from(Span::styled(
            "PersistWatch v1 — Keyboard Shortcuts (Strict Read-Only Mode)",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        kv_line("↑ / ↓ or j / k", "Select previous / next entry"),
        kv_line("g / G", "Jump to first / last entry"),
        kv_line("J / K or PgDn/PgUp", "Scroll forensic inspector panel"),
        kv_line("Tab / ← → / 1-8", "Switch persistence category tab"),
        kv_line(
            "/",
            "Live search (name, path, command, SHA-256, publisher, MITRE)",
        ),
        kv_line(
            "r",
            "Cycle minimum risk filter (CLEAN → LOW → MED → HIGH → CRIT)",
        ),
        kv_line("u", "Toggle unsigned / invalid / missing targets only"),
        kv_line(
            "d",
            "Toggle baseline diff changes only (when baseline loaded)",
        ),
        kv_line(
            "s",
            "Cycle sort order (Risk, Category, Name, Age, Signature)",
        ),
        kv_line("w", "View collector warnings (e.g., Access Denied keys)"),
        kv_line("Esc", "Clear active filters or close modal"),
        kv_line("q / Ctrl+C", "Exit PersistWatch"),
    ];
    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Help (Esc to close) ")
                .border_style(Style::default().fg(Color::Cyan)),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(p, popup);
}

fn render_warnings_modal(frame: &mut Frame, app: &TuiApp, area: Rect) {
    let popup = centered_rect(72, 65, area);
    frame.render_widget(Clear, popup);
    let lines: Vec<Line> = if app.snapshot.warnings.is_empty() {
        vec![Line::from(
            "No collector warnings were recorded during this scan.",
        )]
    } else {
        app.snapshot
            .warnings
            .iter()
            .map(|w| {
                Line::from(vec![
                    Span::styled(
                        format!("[{}] ", w.category.short_label()),
                        Style::default().fg(Color::Yellow),
                    ),
                    Span::styled(
                        format!("{}: ", w.location),
                        Style::default().fg(Color::White),
                    ),
                    Span::styled(w.message.clone(), Style::default().fg(Color::Gray)),
                ])
            })
            .collect()
    };

    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(
                    " Collector Warnings ({}) — ↑↓/PgUp/PgDn scroll, Esc to close ",
                    app.snapshot.warnings.len()
                ))
                .border_style(Style::default().fg(Color::Yellow)),
        )
        .scroll((app.warnings_scroll, 0))
        .wrap(Wrap { trim: false });
    frame.render_widget(p, popup);
}

fn kv_line(key: &str, val: &str) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{key}: "), Style::default().fg(Color::DarkGray)),
        Span::styled(val.to_string(), Style::default().fg(Color::White)),
    ])
}

fn section_header(title: &str) -> Line<'static> {
    Line::from(Span::styled(
        format!("── {title} ──"),
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    ))
}

fn risk_style(risk: RiskLevel) -> Style {
    match risk {
        RiskLevel::Critical => Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        RiskLevel::High => Style::default()
            .fg(Color::LightRed)
            .add_modifier(Modifier::BOLD),
        RiskLevel::Medium => Style::default().fg(Color::Yellow),
        RiskLevel::Low => Style::default().fg(Color::Blue),
        RiskLevel::Clean => Style::default().fg(Color::Green),
    }
}

fn risk_badge_style(risk: RiskLevel) -> Style {
    match risk {
        RiskLevel::Critical => Style::default()
            .fg(Color::White)
            .bg(Color::Red)
            .add_modifier(Modifier::BOLD),
        RiskLevel::High => Style::default()
            .fg(Color::Black)
            .bg(Color::LightRed)
            .add_modifier(Modifier::BOLD),
        RiskLevel::Medium => Style::default()
            .fg(Color::Black)
            .bg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
        RiskLevel::Low => Style::default()
            .fg(Color::White)
            .bg(Color::Blue)
            .add_modifier(Modifier::BOLD),
        RiskLevel::Clean => Style::default()
            .fg(Color::Black)
            .bg(Color::Green)
            .add_modifier(Modifier::BOLD),
    }
}

fn sig_style(sig: SignatureStatus) -> Style {
    if sig.is_trusted() {
        Style::default().fg(Color::Green)
    } else if sig.is_concerning() {
        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::DarkGray)
    }
}

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vertical[1])[1]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::CollectorConfig;
    use crate::demo::{generate_demo_baseline, generate_demo_current};
    use crate::snapshot::diff_snapshots;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    #[test]
    fn renders_full_tui_dashboard_and_modals_via_test_backend() {
        let cfg = CollectorConfig::default();
        let base = generate_demo_baseline(&cfg);
        let curr = generate_demo_current(&cfg);
        let diff = diff_snapshots(&base, &curr, false);

        let mut app = TuiApp::new(curr, Some(diff));
        let backend = TestBackend::new(130, 38);
        let mut terminal = Terminal::new(backend).unwrap();

        terminal.draw(|f| render(f, &mut app)).unwrap();
        let buf = terminal.backend().buffer();
        let rendered: String = buf
            .content()
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect();
        assert!(rendered.contains("PersistWatch"));
        assert!(rendered.contains("READ-ONLY"));
        assert!(rendered.contains("Forensic Inspector"));

        // Also render help modal cleanly without panic
        app.show_help = true;
        terminal.draw(|f| render(f, &mut app)).unwrap();
        let rendered_help: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect();
        assert!(rendered_help.contains("Keyboard Shortcuts"));
    }
}
