//! Ratatui rendering layout for `PersistWatch`'s interactive security dashboard.
//!
//! Styled with the calm, precision-engineering **Aegis Native** palette:
//! restrained graphite surfaces, hairline borders, cobalt focus accent, and
//! muted semantic severity indicators (emerald, amber, crimson). Every dynamic
//! string is passed through [`crate::sanitize::sanitize_display`] before
//! rendering so untrusted registry values, paths, or commands can never inject
//! ANSI/OSC escapes, `BiDi` Trojan-Source overrides, or control characters.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Cell, Clear, Paragraph, Row, Table, Wrap};
use ratatui::Frame;

use crate::model::{Category, RiskLevel, SignatureStatus};
use crate::sanitize::{sanitize_and_truncate, sanitize_display};
use crate::snapshot::DiffKind;
use crate::tui::app::{DisplayRow, TuiApp};

/// Restrained Aegis Native color palette (with automatic `NO_COLOR` fallback).
#[derive(Debug, Clone, Copy)]
struct Palette {
    canvas: Color,
    surface: Color,
    select_bg: Color,
    border: Color,
    border_focus: Color,
    ink: Color,
    ink_secondary: Color,
    ink_muted: Color,
    cobalt: Color,
    emerald: Color,
    low_emerald: Color,
    amber: Color,
    crimson: Color,
    crimson_bold: Color,
    monochrome: bool,
}

impl Palette {
    const fn aegis_native() -> Self {
        Self {
            canvas: Color::Rgb(17, 19, 24),           // #111318
            surface: Color::Rgb(22, 25, 33),          // #161921
            select_bg: Color::Rgb(29, 42, 63),        // #1D2A3F calm cobalt wash
            border: Color::Rgb(42, 48, 60),           // #2A303C hairline slate
            border_focus: Color::Rgb(59, 130, 246),   // #3B82F6 cobalt focus
            ink: Color::Rgb(241, 245, 249),           // #F1F5F9
            ink_secondary: Color::Rgb(148, 163, 184), // #94A3B8
            ink_muted: Color::Rgb(100, 116, 139),     // #64748B
            cobalt: Color::Rgb(96, 165, 250),         // #60A5FA
            emerald: Color::Rgb(52, 211, 153),        // #34D399 clean/trusted
            low_emerald: Color::Rgb(110, 231, 183),   // #6EE7B7 low/informational
            amber: Color::Rgb(251, 191, 36),          // #FBBF24 medium/warn
            crimson: Color::Rgb(248, 113, 113),       // #F87171 high
            crimson_bold: Color::Rgb(239, 68, 68),    // #EF4444 critical
            monochrome: false,
        }
    }

    const fn monochrome() -> Self {
        Self {
            canvas: Color::Reset,
            surface: Color::Reset,
            select_bg: Color::Reset,
            border: Color::Reset,
            border_focus: Color::Reset,
            ink: Color::Reset,
            ink_secondary: Color::Reset,
            ink_muted: Color::Reset,
            cobalt: Color::Reset,
            emerald: Color::Reset,
            low_emerald: Color::Reset,
            amber: Color::Reset,
            crimson: Color::Reset,
            crimson_bold: Color::Reset,
            monochrome: true,
        }
    }

    fn from_env() -> Self {
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        if no_color {
            Self::monochrome()
        } else {
            Self::aegis_native()
        }
    }

    fn risk_style(&self, risk: RiskLevel) -> Style {
        if self.monochrome {
            return match risk {
                RiskLevel::Critical | RiskLevel::High => {
                    Style::default().add_modifier(Modifier::BOLD)
                }
                RiskLevel::Medium => Style::default(),
                RiskLevel::Low | RiskLevel::Clean => Style::default().add_modifier(Modifier::DIM),
            };
        }
        match risk {
            RiskLevel::Critical => Style::default()
                .fg(self.crimson_bold)
                .add_modifier(Modifier::BOLD),
            RiskLevel::High => Style::default()
                .fg(self.crimson)
                .add_modifier(Modifier::BOLD),
            RiskLevel::Medium => Style::default().fg(self.amber),
            RiskLevel::Low => Style::default().fg(self.low_emerald),
            RiskLevel::Clean => Style::default().fg(self.emerald),
        }
    }

    fn sig_style(&self, sig: SignatureStatus) -> Style {
        if self.monochrome {
            return if sig.is_concerning() {
                Style::default().add_modifier(Modifier::BOLD)
            } else {
                Style::default().add_modifier(Modifier::DIM)
            };
        }
        if sig.is_trusted() {
            Style::default().fg(self.emerald)
        } else if sig.is_concerning() {
            Style::default()
                .fg(self.crimson)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(self.ink_muted)
        }
    }

    fn diff_style(&self, kind: DiffKind) -> Style {
        if self.monochrome {
            return Style::default().add_modifier(Modifier::BOLD);
        }
        match kind {
            DiffKind::Added => Style::default().fg(self.amber).add_modifier(Modifier::BOLD),
            DiffKind::Changed => Style::default()
                .fg(self.crimson_bold)
                .add_modifier(Modifier::BOLD),
            DiffKind::Removed => Style::default().fg(self.cobalt),
            DiffKind::Unchanged => Style::default().fg(self.ink_muted),
        }
    }

    fn select_style(&self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
        } else {
            Style::default()
                .bg(self.select_bg)
                .fg(self.ink)
                .add_modifier(Modifier::BOLD)
        }
    }

    fn panel_block<'a>(&self, title: impl Into<Line<'a>>, focused: bool) -> Block<'a> {
        let border_color = if focused {
            self.border_focus
        } else {
            self.border
        };
        let mut block = Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Plain)
            .border_style(Style::default().fg(border_color))
            .title(title);
        if !self.monochrome {
            block = block.style(Style::default().bg(self.canvas).fg(self.ink));
        }
        block
    }
}

/// Renders the entire `PersistWatch` dashboard onto `frame`.
pub fn render(frame: &mut Frame, app: &mut TuiApp) {
    let pal = Palette::from_env();
    render_with_palette(frame, app, pal);
}

fn render_with_palette(frame: &mut Frame, app: &mut TuiApp, pal: Palette) {
    let area = frame.area();
    if area.width == 0 || area.height == 0 {
        return;
    }

    // Paint calm canvas background when color is enabled.
    if !pal.monochrome {
        frame.render_widget(
            Block::default().style(Style::default().bg(pal.canvas).fg(pal.ink)),
            area,
        );
    }

    // Gracefully handle extremely small terminal panes without panic.
    if area.width < 24 || area.height < 8 {
        let msg = Paragraph::new(vec![
            Line::from(Span::styled(
                "PersistWatch",
                Style::default().fg(pal.ink).add_modifier(Modifier::BOLD),
            )),
            Line::from(Span::styled(
                format!("Terminal too small ({}x{}).", area.width, area.height),
                Style::default().fg(pal.ink_secondary),
            )),
            Line::from(Span::styled(
                "Resize >= 60x18 (q: quit)",
                Style::default().fg(pal.ink_muted),
            )),
        ])
        .wrap(Wrap { trim: true });
        frame.render_widget(msg, area);
        return;
    }

    let compact = area.height < 22;
    let outer = if compact {
        // Ultra-compact chrome for 60x18 and tight panes: leaves ~12 rows for entries.
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(2), // Compact top header + KPI bar
                Constraint::Length(1), // Single-line windowed tabs
                Constraint::Length(1), // Single-line search & filters
                Constraint::Min(5),    // Full-width entries table (Enter opens details)
                Constraint::Length(1), // Footer keybinding bar
            ])
            .split(area)
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(4), // Hairline header + KPI metrics strip
                Constraint::Length(3), // Hairline category tabs
                Constraint::Length(3), // Hairline search & filter strip
                Constraint::Min(8),    // Main table + forensic inspector split
                Constraint::Length(1), // Recessed footer keybinding bar
            ])
            .split(area)
    };

    render_header(frame, app, outer[0], compact, &pal);
    render_tabs(frame, app, outer[1], compact, &pal);
    render_filter_bar(frame, app, outer[2], compact, &pal);
    render_main_split(frame, app, outer[3], compact, &pal);
    render_footer(frame, app, outer[4], &pal);

    if app.show_help {
        render_help_modal(frame, app, area, &pal);
    } else if app.show_warnings {
        render_warnings_modal(frame, app, area, &pal);
    } else if app.show_details {
        render_details_modal(frame, app, area, &pal);
    }
}

fn render_header(frame: &mut Frame, app: &TuiApp, area: Rect, compact: bool, pal: &Palette) {
    let s = &app.snapshot;
    let sum = &s.summary;
    let inner_w = if compact {
        usize::from(area.width)
    } else {
        usize::from(area.width.saturating_sub(2))
    };

    let version = sanitize_display(&s.tool_version);
    let host = sanitize_display(&s.hostname);
    let os = sanitize_display(&s.os);
    let mode = sanitize_display(&s.mode);
    let captured = s.captured_at.format("%Y-%m-%d %H:%M UTC").to_string();

    let mut line1_spans = vec![
        Span::styled(" ▪ ", Style::default().fg(pal.cobalt)),
        Span::styled(
            "PersistWatch",
            Style::default().fg(pal.ink).add_modifier(Modifier::BOLD),
        ),
        Span::styled(format!(" v{version}"), Style::default().fg(pal.ink_muted)),
        Span::styled("  ● ", Style::default().fg(pal.emerald)),
        Span::styled("READ-ONLY", Style::default().fg(pal.ink_secondary)),
    ];

    // Append host/mode/OS/timestamp progressively based on available width so nothing clips mid-word.
    let meta_full = format!("  │  {host}  ·  {os}  ·  {mode}  ·  {captured}");
    let meta_med = format!("  │  {host}  ·  {mode}  ·  {captured}");
    let meta_short = format!("  │  {host} · {mode}");
    let base_len = 28 + version.chars().count();
    let chosen_meta = if base_len + meta_full.chars().count() <= inner_w {
        meta_full
    } else if base_len + meta_med.chars().count() <= inner_w {
        meta_med
    } else if base_len + meta_short.chars().count() <= inner_w {
        meta_short
    } else {
        let avail = inner_w.saturating_sub(base_len + 4);
        if avail >= 6 {
            format!("  │ {}", sanitize_and_truncate(&host, avail))
        } else {
            String::new()
        }
    };
    if !chosen_meta.is_empty() {
        line1_spans.push(Span::styled(
            chosen_meta,
            Style::default().fg(pal.ink_secondary),
        ));
    }

    // Line 2: Calm flat KPI strip with semantic dots (zero counts stay muted).
    let mut line2_spans = vec![
        Span::styled(" Entries ", Style::default().fg(pal.ink_muted)),
        Span::styled(
            format!("{}", sum.total_entries),
            Style::default().fg(pal.ink).add_modifier(Modifier::BOLD),
        ),
    ];

    push_kpi_metric(
        &mut line2_spans,
        "CRIT",
        sum.critical,
        pal.risk_style(RiskLevel::Critical),
        pal,
    );
    push_kpi_metric(
        &mut line2_spans,
        "HIGH",
        sum.high,
        pal.risk_style(RiskLevel::High),
        pal,
    );
    if inner_w >= 72 {
        push_kpi_metric(
            &mut line2_spans,
            "MED",
            sum.medium,
            pal.risk_style(RiskLevel::Medium),
            pal,
        );
        push_kpi_metric(
            &mut line2_spans,
            "LOW",
            sum.low,
            pal.risk_style(RiskLevel::Low),
            pal,
        );
    }
    push_kpi_metric(
        &mut line2_spans,
        "CLEAN",
        sum.clean,
        pal.risk_style(RiskLevel::Clean),
        pal,
    );

    if inner_w >= 86 {
        line2_spans.push(Span::styled("  │  ", Style::default().fg(pal.border)));
        line2_spans.push(Span::styled(
            "Unsigned ",
            Style::default().fg(pal.ink_muted),
        ));
        let unsig_style = if sum.unsigned_or_untrusted > 0 {
            Style::default().fg(pal.amber).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(pal.ink_muted)
        };
        line2_spans.push(Span::styled(
            format!("{}", sum.unsigned_or_untrusted),
            unsig_style,
        ));
        if sum.warning_count > 0 || inner_w >= 102 {
            line2_spans.push(Span::styled("  Warn ", Style::default().fg(pal.ink_muted)));
            line2_spans.push(Span::styled(
                format!("{}", sum.warning_count),
                if sum.warning_count > 0 {
                    Style::default().fg(pal.amber)
                } else {
                    Style::default().fg(pal.ink_muted)
                },
            ));
        }
    }

    if let Some(d) = &app.diff {
        if inner_w >= 66 {
            line2_spans.push(Span::styled("  │  ", Style::default().fg(pal.border)));
            line2_spans.push(Span::styled("Diff ", Style::default().fg(pal.ink_muted)));
            line2_spans.push(Span::styled(
                format!("+{} ", d.summary.added),
                if d.summary.added > 0 {
                    pal.diff_style(DiffKind::Added)
                } else {
                    Style::default().fg(pal.ink_muted)
                },
            ));
            line2_spans.push(Span::styled(
                format!("~{} ", d.summary.changed),
                if d.summary.changed > 0 {
                    pal.diff_style(DiffKind::Changed)
                } else {
                    Style::default().fg(pal.ink_muted)
                },
            ));
            line2_spans.push(Span::styled(
                format!("-{}", d.summary.removed),
                if d.summary.removed > 0 {
                    pal.diff_style(DiffKind::Removed)
                } else {
                    Style::default().fg(pal.ink_muted)
                },
            ));
        }
    }

    let lines = vec![Line::from(line1_spans), Line::from(line2_spans)];
    if compact {
        let p = Paragraph::new(lines).style(Style::default().bg(pal.surface).fg(pal.ink));
        frame.render_widget(p, area);
    } else {
        let block = Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Plain)
            .border_style(Style::default().fg(pal.border))
            .style(Style::default().bg(pal.surface).fg(pal.ink));
        frame.render_widget(Paragraph::new(lines).block(block), area);
    }
}

fn push_kpi_metric(
    spans: &mut Vec<Span<'static>>,
    label: &'static str,
    count: usize,
    active_style: Style,
    pal: &Palette,
) {
    spans.push(Span::styled("  ·  ", Style::default().fg(pal.border)));
    if count > 0 {
        spans.push(Span::styled("● ", active_style));
        spans.push(Span::styled(format!("{label} "), active_style));
        spans.push(Span::styled(
            format!("{count}"),
            Style::default().fg(pal.ink).add_modifier(Modifier::BOLD),
        ));
    } else {
        spans.push(Span::styled(
            format!("{label} 0"),
            Style::default().fg(pal.ink_muted),
        ));
    }
}

fn render_tabs(frame: &mut Frame, app: &TuiApp, area: Rect, compact: bool, pal: &Palette) {
    let mut items: Vec<(usize, String)> = Vec::with_capacity(Category::all().len() + 1);
    items.push((0, format!("[1] All ({})", app.tab_count(0))));
    for (idx, cat) in Category::all().iter().enumerate() {
        let tab_num = idx + 2;
        let count = app.tab_count(idx + 1);
        items.push((
            idx + 1,
            format!("[{tab_num}] {} ({count})", cat.short_label()),
        ));
    }

    let inner_w = if compact {
        usize::from(area.width)
    } else {
        usize::from(area.width.saturating_sub(2))
    };

    // Window the tab strip around `app.selected_tab` so narrow terminals always show the active tab.
    let (start_idx, end_idx) = compute_tab_window(&items, app.selected_tab, inner_w);
    let mut spans: Vec<Span<'static>> = Vec::new();
    if start_idx > 0 {
        spans.push(Span::styled("‹ ", Style::default().fg(pal.ink_muted)));
    } else {
        spans.push(Span::raw(" "));
    }

    for (pos, (tab_idx, label)) in items[start_idx..end_idx].iter().enumerate() {
        if pos > 0 {
            spans.push(Span::styled(" │ ", Style::default().fg(pal.border)));
        }
        if *tab_idx == app.selected_tab {
            let active_style = if pal.monochrome {
                Style::default().add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
            } else {
                Style::default().fg(pal.cobalt).add_modifier(Modifier::BOLD)
            };
            spans.push(Span::styled(label.clone(), active_style));
        } else {
            spans.push(Span::styled(
                label.clone(),
                Style::default().fg(pal.ink_secondary),
            ));
        }
    }

    if end_idx < items.len() {
        spans.push(Span::styled(" ›", Style::default().fg(pal.ink_muted)));
    }

    let line = Line::from(spans);
    if compact {
        let p = Paragraph::new(line).style(Style::default().bg(pal.canvas).fg(pal.ink));
        frame.render_widget(p, area);
    } else {
        let block = pal.panel_block(
            Span::styled(" Categories ", Style::default().fg(pal.ink_secondary)),
            false,
        );
        frame.render_widget(Paragraph::new(line).block(block), area);
    }
}

/// Computes a slice `[start, end)` of `items` that fits inside `max_width` and
/// is guaranteed to contain `selected`.
fn compute_tab_window(
    items: &[(usize, String)],
    selected: usize,
    max_width: usize,
) -> (usize, usize) {
    if items.is_empty() {
        return (0, 0);
    }
    let sep_w = 3usize; // " │ "
    let total_w: usize = items
        .iter()
        .enumerate()
        .map(|(i, (_, s))| s.chars().count() + if i > 0 { sep_w } else { 0 })
        .sum();
    if total_w + 2 <= max_width {
        return (0, items.len());
    }

    let sel = selected.min(items.len() - 1);
    let mut start = sel;
    let mut end = sel + 1;
    let mut used = items[sel].1.chars().count() + 4; // reserve space for ‹ / ›

    loop {
        let mut grew = false;
        if end < items.len() {
            let add = sep_w + items[end].1.chars().count();
            if used + add <= max_width {
                used += add;
                end += 1;
                grew = true;
            }
        }
        if start > 0 {
            let add = sep_w + items[start - 1].1.chars().count();
            if used + add <= max_width {
                used += add;
                start -= 1;
                grew = true;
            }
        }
        if !grew {
            break;
        }
    }
    (start, end)
}

fn render_filter_bar(frame: &mut Frame, app: &TuiApp, area: Rect, compact: bool, pal: &Palette) {
    let inner_w = if compact {
        usize::from(area.width)
    } else {
        usize::from(area.width.saturating_sub(2))
    };

    let clean_query = sanitize_display(&app.search_query);
    let search_max = inner_w.saturating_div(3).max(12);
    let shown_query = sanitize_and_truncate(&clean_query, search_max);

    let mut spans: Vec<Span<'static>> = Vec::new();
    if app.search_active {
        spans.push(Span::styled(
            " / ",
            Style::default().fg(pal.cobalt).add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(
            format!("{shown_query}▏"),
            Style::default().fg(pal.ink).add_modifier(Modifier::BOLD),
        ));
    } else if shown_query.is_empty() {
        spans.push(Span::styled(
            " / press '/' to filter",
            Style::default().fg(pal.ink_muted),
        ));
    } else {
        spans.push(Span::styled(" / ", Style::default().fg(pal.cobalt)));
        spans.push(Span::styled(
            shown_query,
            Style::default().fg(pal.ink).add_modifier(Modifier::BOLD),
        ));
    }

    spans.push(Span::styled("  │  ", Style::default().fg(pal.border)));
    spans.push(Span::styled("Risk:", Style::default().fg(pal.ink_muted)));
    let risk_chip_style = if app.min_risk == RiskLevel::Clean {
        Style::default().fg(pal.ink_secondary)
    } else {
        pal.risk_style(app.min_risk)
    };
    spans.push(Span::styled(
        if app.min_risk == RiskLevel::Clean {
            "ALL"
        } else {
            app.min_risk.label()
        },
        risk_chip_style,
    ));

    if inner_w >= 62 {
        spans.push(Span::styled("  ·  ", Style::default().fg(pal.border)));
        spans.push(Span::styled(
            if app.only_unsigned {
                "Unsigned:ON"
            } else {
                "Unsigned:off"
            },
            if app.only_unsigned {
                Style::default().fg(pal.amber).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(pal.ink_muted)
            },
        ));
    }

    if app.diff.is_some() && inner_w >= 76 {
        spans.push(Span::styled("  ·  ", Style::default().fg(pal.border)));
        spans.push(Span::styled(
            if app.only_diff_changes {
                "Diff:ON"
            } else {
                "Diff:off"
            },
            if app.only_diff_changes {
                Style::default().fg(pal.cobalt).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(pal.ink_muted)
            },
        ));
    }

    if inner_w >= 54 {
        spans.push(Span::styled("  ·  ", Style::default().fg(pal.border)));
        spans.push(Span::styled("Sort:", Style::default().fg(pal.ink_muted)));
        spans.push(Span::styled(
            app.sort_mode.label(),
            Style::default().fg(pal.ink_secondary),
        ));
    }

    spans.push(Span::styled(
        format!("  ({}/{})", app.visible_count(), app.total_rows()),
        Style::default().fg(pal.ink_muted),
    ));

    let line = Line::from(spans);
    if compact {
        let p = Paragraph::new(line).style(Style::default().bg(pal.surface).fg(pal.ink));
        frame.render_widget(p, area);
    } else {
        let block = pal.panel_block(Line::from(""), app.search_active);
        frame.render_widget(Paragraph::new(line).block(block), area);
    }
}

fn render_main_split(
    frame: &mut Frame,
    app: &mut TuiApp,
    area: Rect,
    compact: bool,
    pal: &Palette,
) {
    if compact {
        // At 60x18 (compact), dedicate the full main area to the entries table so rows stay legible;
        // pressing Enter opens the full Forensic Inspector overlay.
        render_entries_table(frame, app, area, true, pal);
        return;
    }

    let chunks = if area.width >= 104 {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(56), Constraint::Percentage(44)])
            .split(area)
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(54), Constraint::Percentage(46)])
            .split(area)
    };

    render_entries_table(frame, app, chunks[0], false, pal);
    render_inspector(frame, app, chunks[1], false, pal);
}

fn render_entries_table(
    frame: &mut Frame,
    app: &mut TuiApp,
    area: Rect,
    compact: bool,
    pal: &Palette,
) {
    let has_diff = app.diff.is_some();
    let inner_w = usize::from(area.width.saturating_sub(2));
    let narrow_cols = inner_w < 64;
    let show_publisher = !has_diff && inner_w >= 76;

    let header_cells: Vec<Cell> = if narrow_cols {
        if has_diff {
            vec![
                Cell::from("Δ"),
                Cell::from("Risk"),
                Cell::from("Cat"),
                Cell::from("Name"),
                Cell::from("Sig"),
            ]
        } else {
            vec![
                Cell::from("Risk"),
                Cell::from("Cat"),
                Cell::from("Name"),
                Cell::from("Signature"),
            ]
        }
    } else if has_diff {
        vec![
            Cell::from("Δ"),
            Cell::from("Risk"),
            Cell::from("Category"),
            Cell::from("Name"),
            Cell::from("Signature"),
            Cell::from(" Age"),
        ]
    } else if show_publisher {
        vec![
            Cell::from("Risk"),
            Cell::from("Category"),
            Cell::from("Name"),
            Cell::from("Signature"),
            Cell::from(" Age"),
            Cell::from("Publisher"),
        ]
    } else {
        vec![
            Cell::from("Risk"),
            Cell::from("Category"),
            Cell::from("Name"),
            Cell::from("Signature"),
            Cell::from(" Age"),
        ]
    };

    let mut header = Row::new(header_cells).style(
        Style::default()
            .fg(pal.ink_secondary)
            .add_modifier(Modifier::BOLD),
    );
    if !compact {
        header = header.bottom_margin(1);
    }

    // Reserve fixed columns + highlight symbol ("▸ ") + inter-column spacing so long names
    // truncate cleanly with `…` instead of hard-clipping at the column boundary.
    let name_max = if narrow_cols {
        inner_w
            .saturating_sub(if has_diff { 33 } else { 31 })
            .max(10)
    } else if show_publisher {
        inner_w.saturating_sub(63).max(12)
    } else if has_diff {
        inner_w.saturating_sub(47).max(12)
    } else {
        inner_w.saturating_sub(44).max(14)
    };

    let rows: Vec<Row> = app
        .visible_rows()
        .into_iter()
        .map(|row| build_table_row(row, has_diff, narrow_cols, show_publisher, name_max, pal))
        .collect();

    let widths: Vec<Constraint> = if narrow_cols {
        if has_diff {
            vec![
                Constraint::Length(2),
                Constraint::Length(7),
                Constraint::Length(8),
                Constraint::Min(10),
                Constraint::Length(9),
            ]
        } else {
            vec![
                Constraint::Length(7),
                Constraint::Length(8),
                Constraint::Min(10),
                Constraint::Length(11),
            ]
        }
    } else if has_diff {
        vec![
            Constraint::Length(2),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Min(16),
            Constraint::Length(13),
            Constraint::Length(5),
        ]
    } else if show_publisher {
        vec![
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Min(14),
            Constraint::Length(13),
            Constraint::Length(5),
            Constraint::Length(16),
        ]
    } else {
        vec![
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Min(16),
            Constraint::Length(13),
            Constraint::Length(5),
        ]
    };

    let title_text = if compact {
        format!(" Entries ({}) · Enter:Inspect ", app.visible_count())
    } else {
        format!(" Entries ({}) ", app.visible_count())
    };
    let table_block = pal.panel_block(
        Span::styled(
            title_text,
            Style::default().fg(pal.ink).add_modifier(Modifier::BOLD),
        ),
        !app.search_active && !app.show_details && !app.show_help && !app.show_warnings,
    );

    if rows.is_empty() {
        let empty = Paragraph::new(vec![
            Line::from(""),
            Line::from(Span::styled(
                "  No persistence entries match the active filters.",
                Style::default().fg(pal.ink_secondary),
            )),
            Line::from(Span::styled(
                "  Press Esc to reset filters or / to edit search.",
                Style::default().fg(pal.ink_muted),
            )),
        ])
        .block(table_block);
        frame.render_widget(empty, area);
        return;
    }

    let table = Table::new(rows, widths)
        .header(header)
        .block(table_block)
        .row_highlight_style(pal.select_style())
        .highlight_symbol("▸ ");

    frame.render_stateful_widget(table, area, &mut app.table_state);
}

fn compact_risk_label(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::Critical => "● CRIT",
        RiskLevel::High => "● HIGH",
        RiskLevel::Medium => "● MED",
        RiskLevel::Low => "● LOW",
        RiskLevel::Clean => "● CLN",
    }
}

fn wide_risk_label(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::Critical => "● CRITICAL",
        RiskLevel::High => "● HIGH",
        RiskLevel::Medium => "● MEDIUM",
        RiskLevel::Low => "● LOW",
        RiskLevel::Clean => "● CLEAN",
    }
}

fn build_table_row(
    row: &DisplayRow,
    has_diff: bool,
    narrow_cols: bool,
    show_publisher: bool,
    name_max: usize,
    pal: &Palette,
) -> Row<'static> {
    let sig = row
        .entry
        .signature_status()
        .unwrap_or(SignatureStatus::NotApplicable);
    let age = row
        .entry
        .age_days()
        .map_or_else(|| "   -".to_string(), |d| format!("{d:>3}d"));
    let clean_name = sanitize_and_truncate(&row.entry.name, name_max);
    let clean_publisher = row
        .entry
        .publisher()
        .map_or_else(|| "-".to_string(), |p| sanitize_and_truncate(p, 16));
    let risk_text = if narrow_cols {
        compact_risk_label(row.effective_risk)
    } else {
        wide_risk_label(row.effective_risk)
    };
    let cat_text = if narrow_cols {
        sanitize_and_truncate(row.entry.category.short_label(), 8)
    } else {
        row.entry.category.short_label().to_string()
    };
    let sig_text = if narrow_cols {
        sanitize_and_truncate(sig.label(), if has_diff { 9 } else { 11 })
    } else {
        sig.label().to_string()
    };

    let risk_cell = Cell::from(risk_text).style(pal.risk_style(row.effective_risk));
    let cat_cell = Cell::from(cat_text).style(Style::default().fg(pal.ink_secondary));
    let name_cell = Cell::from(clean_name).style(Style::default().fg(pal.ink));
    let sig_cell = Cell::from(sig_text).style(pal.sig_style(sig));
    let age_cell = Cell::from(age).style(Style::default().fg(pal.ink_secondary));
    let pub_cell = Cell::from(clean_publisher).style(Style::default().fg(pal.ink_muted));

    let diff_cell = match row.diff_kind() {
        Some(kind @ (DiffKind::Added | DiffKind::Changed | DiffKind::Removed)) => {
            Cell::from(kind.symbol()).style(pal.diff_style(kind))
        }
        _ => Cell::from(" ").style(Style::default().fg(pal.ink_muted)),
    };

    if narrow_cols {
        if has_diff {
            Row::new(vec![diff_cell, risk_cell, cat_cell, name_cell, sig_cell])
        } else {
            Row::new(vec![risk_cell, cat_cell, name_cell, sig_cell])
        }
    } else if has_diff {
        Row::new(vec![
            diff_cell, risk_cell, cat_cell, name_cell, sig_cell, age_cell,
        ])
    } else if show_publisher {
        Row::new(vec![
            risk_cell, cat_cell, name_cell, sig_cell, age_cell, pub_cell,
        ])
    } else {
        Row::new(vec![risk_cell, cat_cell, name_cell, sig_cell, age_cell])
    }
}

fn build_inspector_lines(row: &DisplayRow, pal: &Palette) -> Vec<Line<'static>> {
    let e = &row.entry;
    let mut lines: Vec<Line<'static>> = Vec::new();

    // Header: severity dot + label + sanitized entry name + score
    lines.push(Line::from(vec![
        Span::styled(
            wide_risk_label(row.effective_risk),
            pal.risk_style(row.effective_risk),
        ),
        Span::raw("  "),
        Span::styled(
            sanitize_display(&e.name),
            Style::default().fg(pal.ink).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("  ({}/100)", e.risk_score),
            Style::default().fg(pal.ink_muted),
        ),
    ]));

    if let Some(d) = &row.diff {
        lines.push(Line::from(vec![
            Span::styled(
                format!("{:<11} ", "Diff"),
                Style::default().fg(pal.ink_muted),
            ),
            Span::styled(
                format!("{} {}", d.kind.symbol(), d.kind.label()),
                pal.diff_style(d.kind),
            ),
        ]));
    }

    lines.push(kv_line("Category", e.category.display_name(), pal));
    lines.push(kv_line(
        "Status",
        if e.enabled { "Enabled" } else { "Disabled" },
        pal,
    ));
    lines.push(kv_line("Location", &e.location, pal));

    if let Some(cmd) = &e.command {
        lines.push(kv_line("Command", cmd, pal));
    }
    if let Some(args) = &e.arguments {
        if !args.trim().is_empty() {
            lines.push(kv_line("Arguments", args, pal));
        }
    }
    if let Some(target) = &e.target_path {
        lines.push(kv_line("Target", target, pal));
    }

    // Verification evidence section
    if let Some(ev) = &e.evidence {
        lines.push(Line::from(""));
        lines.push(section_header("Authenticode & File Evidence", pal));
        lines.push(Line::from(vec![
            Span::styled(
                format!("{:<11} ", "Signature"),
                Style::default().fg(pal.ink_muted),
            ),
            Span::styled("● ", pal.sig_style(ev.signature.status)),
            Span::styled(
                ev.signature.status.label(),
                pal.sig_style(ev.signature.status),
            ),
        ]));
        if let Some(pub_name) = &ev.signature.publisher {
            lines.push(kv_line("Publisher", pub_name, pal));
        }
        if let Some(issuer) = &ev.signature.issuer {
            lines.push(kv_line("Issuer", issuer, pal));
        }
        if let Some(sha) = &ev.sha256 {
            lines.push(kv_line("SHA-256", sha, pal));
        }
        if let Some(sz) = ev.size_bytes {
            lines.push(kv_line("File Size", &format!("{sz} bytes"), pal));
        }
        if let Some(age) = ev.age_days {
            lines.push(kv_line("File Age", &format!("{age} days"), pal));
        }
        if let Some(m) = ev.modified_at {
            lines.push(kv_line(
                "Modified",
                &m.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
                pal,
            ));
        }
        if let Some(cat) = &ev.signature.catalog_path {
            lines.push(kv_line("Catalog", cat, pal));
        }
        if let Some(err_detail) = &ev.signature.error_detail {
            lines.push(kv_line("Verify Err", err_detail, pal));
        }
    }

    // Diff field changes section
    if let Some(d) = &row.diff {
        if !d.field_changes.is_empty() || !d.diff_risk_hints.is_empty() {
            lines.push(Line::from(""));
            lines.push(section_header("Baseline Drift & Diff Hints", pal));
            for fc in &d.field_changes {
                let before = sanitize_display(fc.before.as_deref().unwrap_or("<none>"));
                let after = sanitize_display(fc.after.as_deref().unwrap_or("<none>"));
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("Δ {}: ", sanitize_display(&fc.field)),
                        Style::default().fg(pal.amber),
                    ),
                    Span::styled(before, Style::default().fg(pal.crimson)),
                    Span::styled(" → ", Style::default().fg(pal.ink_muted)),
                    Span::styled(after, Style::default().fg(pal.emerald)),
                ]));
            }
            for h in &d.diff_risk_hints {
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("{} ", compact_risk_label(h.severity)),
                        pal.risk_style(h.severity),
                    ),
                    Span::styled(
                        sanitize_display(&h.title),
                        Style::default().fg(pal.ink).add_modifier(Modifier::BOLD),
                    ),
                ]));
                lines.push(Line::from(Span::styled(
                    format!("  {}", sanitize_display(&h.description)),
                    Style::default().fg(pal.ink_secondary),
                )));
            }
        }
    }

    // Risk hints section
    if !e.risk_hints.is_empty() {
        lines.push(Line::from(""));
        lines.push(section_header("Risk Analysis", pal));
        for hint in &e.risk_hints {
            let mut spans = vec![Span::styled(
                format!("{} ", compact_risk_label(hint.severity)),
                pal.risk_style(hint.severity),
            )];
            if let Some(m) = hint.mitre_attack.as_deref() {
                spans.push(Span::styled(
                    format!("[{}] ", sanitize_display(m)),
                    Style::default().fg(pal.cobalt),
                ));
            }
            spans.push(Span::styled(
                sanitize_display(&hint.title),
                Style::default().fg(pal.ink).add_modifier(Modifier::BOLD),
            ));
            lines.push(Line::from(spans));
            lines.push(Line::from(Span::styled(
                format!("  {}", sanitize_display(&hint.description)),
                Style::default().fg(pal.ink_secondary),
            )));
        }
    }

    // Category metadata section
    if !e.metadata.is_empty() {
        lines.push(Line::from(""));
        lines.push(section_header("Metadata", pal));
        for (k, v) in &e.metadata {
            lines.push(kv_line(k, v, pal));
        }
    }

    lines
}

fn render_inspector(
    frame: &mut Frame,
    app: &mut TuiApp,
    area: Rect,
    is_modal: bool,
    pal: &Palette,
) {
    let Some(row) = app.selected_row().cloned() else {
        let block = pal.panel_block(
            Span::styled(
                " Forensic Inspector ",
                Style::default().fg(pal.ink_secondary),
            ),
            is_modal,
        );
        let empty = Paragraph::new(vec![
            Line::from(""),
            Line::from(Span::styled(
                "  No persistence entry selected.",
                Style::default().fg(pal.ink_secondary),
            )),
            Line::from(Span::styled(
                "  Press Esc to clear active filters.",
                Style::default().fg(pal.ink_muted),
            )),
        ])
        .block(block);
        frame.render_widget(empty, area);
        app.detail_scroll_limit = Some(0);
        return;
    };

    let lines = build_inspector_lines(&row, pal);
    let inner_w = usize::from(area.width.saturating_sub(2)).max(1);
    let inner_h = usize::from(area.height.saturating_sub(2)).max(1);
    let total_wrapped = estimate_wrapped_lines(&lines, inner_w);
    let max_scroll = u16::try_from(total_wrapped.saturating_sub(inner_h)).unwrap_or(u16::MAX);
    app.detail_scroll_limit = Some(max_scroll);
    if app.detail_scroll > max_scroll {
        app.detail_scroll = max_scroll;
    }

    let scroll_hint = if max_scroll > 0 {
        format!(
            " · L{}/{}",
            usize::from(app.detail_scroll) + 1,
            usize::from(max_scroll) + 1
        )
    } else {
        String::new()
    };

    let title = if is_modal {
        format!(" Forensic Inspector{scroll_hint} · n/p:Prev/Next · Esc:Close ")
    } else {
        format!(" Forensic Inspector{scroll_hint} · Enter:Expand · J/K ")
    };

    let block = pal.panel_block(
        Span::styled(
            title,
            Style::default()
                .fg(if is_modal {
                    pal.cobalt
                } else {
                    pal.ink_secondary
                })
                .add_modifier(if is_modal {
                    Modifier::BOLD
                } else {
                    Modifier::empty()
                }),
        ),
        is_modal,
    );

    let detail = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: false })
        .scroll((app.detail_scroll, 0));
    frame.render_widget(detail, area);
}

fn render_details_modal(frame: &mut Frame, app: &mut TuiApp, area: Rect, pal: &Palette) {
    let pct_x = if area.width < 90 { 94 } else { 78 };
    let pct_y = if area.height < 24 { 90 } else { 80 };
    let popup = centered_rect(pct_x, pct_y, area);
    frame.render_widget(Clear, popup);
    render_inspector(frame, app, popup, true, pal);
}

fn render_footer(frame: &mut Frame, app: &TuiApp, area: Rect, pal: &Palette) {
    let w = usize::from(area.width);
    let spans: Vec<Span<'static>> = if let Some(notice) = &app.status_notice {
        vec![
            Span::styled(" ● ", Style::default().fg(pal.cobalt)),
            Span::styled(
                sanitize_and_truncate(notice, w.saturating_sub(4)),
                Style::default().fg(pal.ink),
            ),
        ]
    } else if app.search_active {
        build_key_hints(
            &[
                ("Type", "Filter"),
                ("Enter", "Apply"),
                ("Ctrl+U", "Clear"),
                ("Esc", "Cancel"),
            ],
            pal,
        )
    } else if app.show_details {
        build_key_hints(
            &[
                ("j/k", "Scroll"),
                ("PgUp/Dn", "Page"),
                ("n/p", "Next/Prev"),
                ("Esc", "Close"),
            ],
            pal,
        )
    } else if w < 72 {
        build_key_hints(
            &[
                ("j/k", "Move"),
                ("Enter", "Inspect"),
                ("/", "Find"),
                ("r", "Risk"),
                ("?", "Help"),
                ("q", "Quit"),
            ],
            pal,
        )
    } else if w < 104 {
        let mut pairs = vec![
            ("j/k", "Move"),
            ("Enter", "Inspect"),
            ("Tab", "Cat"),
            ("/", "Find"),
            ("r", "Risk"),
            ("u", "Unsig"),
        ];
        if app.diff.is_some() {
            pairs.push(("d", "Diff"));
        }
        pairs.extend([("s", "Sort"), ("?", "Help"), ("q", "Quit")]);
        build_key_hints(&pairs, pal)
    } else {
        let mut pairs = vec![
            ("j/k", "Move"),
            ("Enter", "Inspect"),
            ("Tab/1-8", "Category"),
            ("/", "Search"),
            ("r", "Risk"),
            ("u", "Unsigned"),
        ];
        if app.diff.is_some() {
            pairs.push(("d", "DiffOnly"));
        }
        pairs.extend([
            ("s", "Sort"),
            ("J/K", "Scroll"),
            ("w", "Warn"),
            ("?", "Help"),
            ("q", "Quit"),
        ]);
        build_key_hints(&pairs, pal)
    };

    let footer_style = if pal.monochrome {
        Style::default()
    } else {
        Style::default().bg(pal.surface).fg(pal.ink_secondary)
    };
    let footer = Paragraph::new(Line::from(spans)).style(footer_style);
    frame.render_widget(footer, area);
}

fn build_key_hints(pairs: &[(&'static str, &'static str)], pal: &Palette) -> Vec<Span<'static>> {
    let mut spans = vec![Span::raw(" ")];
    for (idx, (k, desc)) in pairs.iter().enumerate() {
        if idx > 0 {
            spans.push(Span::raw("  "));
        }
        spans.push(Span::styled(
            *k,
            Style::default().fg(pal.ink).add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(
            format!(":{desc}"),
            Style::default().fg(pal.ink_secondary),
        ));
    }
    spans
}

fn render_help_modal(frame: &mut Frame, app: &mut TuiApp, area: Rect, pal: &Palette) {
    let pct_x = if area.width < 84 { 92 } else { 66 };
    let pct_y = if area.height < 24 { 88 } else { 70 };
    let popup = centered_rect(pct_x, pct_y, area);
    frame.render_widget(Clear, popup);

    let lines = vec![
        Line::from(Span::styled(
            "PersistWatch v1 — Keyboard Shortcuts (Strict Read-Only Mode)",
            Style::default().fg(pal.cobalt).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        help_line("↑ / ↓ or j / k", "Select previous / next entry", pal),
        help_line("g / G or Home/End", "Jump to first / last entry", pal),
        help_line("Enter / i", "Open expanded Forensic Inspector overlay", pal),
        help_line("J / K or PgDn/PgUp", "Scroll forensic inspector panel", pal),
        help_line("Tab / ← → / 1-8", "Switch persistence category tab", pal),
        help_line(
            "/",
            "Live search (name, path, cmd, SHA-256, signer, MITRE)",
            pal,
        ),
        help_line(
            "r",
            "Cycle minimum risk filter (ALL → LOW → MED → HIGH → CRIT)",
            pal,
        ),
        help_line("u", "Toggle unsigned / invalid / missing targets only", pal),
        help_line(
            "d",
            "Toggle baseline diff changes only (when baseline loaded)",
            pal,
        ),
        help_line(
            "s",
            "Cycle sort order (Risk, Category, Name, Age, Signature)",
            pal,
        ),
        help_line(
            "w",
            "View collector warnings (e.g., Access Denied keys)",
            pal,
        ),
        help_line(
            "Esc",
            "Close modal, clear active filters, or quit when clean",
            pal,
        ),
        help_line("q / Ctrl+C", "Exit PersistWatch immediately", pal),
    ];

    let inner_w = usize::from(popup.width.saturating_sub(2)).max(1);
    let inner_h = usize::from(popup.height.saturating_sub(2)).max(1);
    let total_wrapped = estimate_wrapped_lines(&lines, inner_w);
    let max_scroll = u16::try_from(total_wrapped.saturating_sub(inner_h)).unwrap_or(u16::MAX);
    app.help_scroll_limit = Some(max_scroll);
    if app.help_scroll > max_scroll {
        app.help_scroll = max_scroll;
    }

    let p = Paragraph::new(lines)
        .block(pal.panel_block(
            Span::styled(
                " Help (↑↓ scroll · Esc to close) ",
                Style::default().fg(pal.cobalt).add_modifier(Modifier::BOLD),
            ),
            true,
        ))
        .scroll((app.help_scroll, 0))
        .wrap(Wrap { trim: false });
    frame.render_widget(p, popup);
}

fn render_warnings_modal(frame: &mut Frame, app: &mut TuiApp, area: Rect, pal: &Palette) {
    let pct_x = if area.width < 84 { 92 } else { 72 };
    let pct_y = if area.height < 24 { 88 } else { 70 };
    let popup = centered_rect(pct_x, pct_y, area);
    frame.render_widget(Clear, popup);

    let lines: Vec<Line<'static>> = if app.snapshot.warnings.is_empty() {
        vec![Line::from(Span::styled(
            "No collector warnings were recorded during this scan.",
            Style::default().fg(pal.ink_secondary),
        ))]
    } else {
        app.snapshot
            .warnings
            .iter()
            .map(|w| {
                Line::from(vec![
                    Span::styled(
                        format!("[{}] ", w.category.short_label()),
                        Style::default().fg(pal.amber),
                    ),
                    Span::styled(
                        format!("{}: ", sanitize_display(&w.location)),
                        Style::default().fg(pal.ink),
                    ),
                    Span::styled(
                        sanitize_display(&w.message),
                        Style::default().fg(pal.ink_secondary),
                    ),
                ])
            })
            .collect()
    };

    let inner_w = usize::from(popup.width.saturating_sub(2)).max(1);
    let inner_h = usize::from(popup.height.saturating_sub(2)).max(1);
    let total_wrapped = estimate_wrapped_lines(&lines, inner_w);
    let max_scroll = u16::try_from(total_wrapped.saturating_sub(inner_h)).unwrap_or(u16::MAX);
    app.warnings_scroll_limit = Some(max_scroll);
    if app.warnings_scroll > max_scroll {
        app.warnings_scroll = max_scroll;
    }

    let p = Paragraph::new(lines)
        .block(pal.panel_block(
            Span::styled(
                format!(
                    " Collector Warnings ({}) · ↑↓ scroll · Esc:Close ",
                    app.snapshot.warnings.len()
                ),
                Style::default().fg(pal.amber).add_modifier(Modifier::BOLD),
            ),
            true,
        ))
        .scroll((app.warnings_scroll, 0))
        .wrap(Wrap { trim: false });
    frame.render_widget(p, popup);
}

fn kv_line(key: &str, val: &str, pal: &Palette) -> Line<'static> {
    let clean_key = sanitize_display(key);
    let clean_val = sanitize_display(val);
    Line::from(vec![
        Span::styled(
            format!("{clean_key:<11} "),
            Style::default().fg(pal.ink_muted),
        ),
        Span::styled(clean_val, Style::default().fg(pal.ink)),
    ])
}

fn help_line(key: &'static str, desc: &'static str, pal: &Palette) -> Line<'static> {
    Line::from(vec![
        Span::styled(
            format!("{key:<19} "),
            Style::default().fg(pal.ink).add_modifier(Modifier::BOLD),
        ),
        Span::styled(desc, Style::default().fg(pal.ink_secondary)),
    ])
}

fn section_header(title: &str, pal: &Palette) -> Line<'static> {
    Line::from(Span::styled(
        title.to_string(),
        Style::default()
            .fg(pal.ink_secondary)
            .add_modifier(Modifier::BOLD),
    ))
}

fn estimate_wrapped_lines(lines: &[Line<'_>], width: usize) -> usize {
    let w = width.max(1);
    lines
        .iter()
        .map(|l| {
            let chars = l.width().max(1);
            chars.div_ceil(w)
        })
        .sum()
}

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let px = percent_x.min(100);
    let py = percent_y.min(100);
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - py) / 2),
            Constraint::Percentage(py),
            Constraint::Percentage(100 - py - (100 - py) / 2),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - px) / 2),
            Constraint::Percentage(px),
            Constraint::Percentage(100 - px - (100 - px) / 2),
        ])
        .split(vertical[1])[1]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::CollectorConfig;
    use crate::demo::{generate_demo_baseline, generate_demo_current};
    use crate::model::{
        CollectorWarning, FileEvidence, PersistenceEntry, ScanSnapshot, SignatureInfo,
    };
    use crate::snapshot::diff_snapshots;
    use chrono::Utc;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn render_to_string(app: &mut TuiApp, width: u16, height: u16) -> String {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| render(f, app)).unwrap();
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn renders_full_tui_dashboard_and_modals_via_test_backend() {
        let cfg = CollectorConfig::default();
        let base = generate_demo_baseline(&cfg);
        let curr = generate_demo_current(&cfg);
        let diff = diff_snapshots(&base, &curr, false);

        let mut app = TuiApp::new(curr, Some(diff));
        let rendered = render_to_string(&mut app, 130, 38);
        assert!(rendered.contains("PersistWatch"));
        assert!(rendered.contains("READ-ONLY"));
        assert!(rendered.contains("Forensic Inspector"));

        // Help modal renders cleanly
        app.show_help = true;
        let rendered_help = render_to_string(&mut app, 130, 38);
        assert!(rendered_help.contains("Keyboard Shortcuts"));
        app.show_help = false;

        // Warnings modal renders cleanly
        app.show_warnings = true;
        let rendered_warn = render_to_string(&mut app, 130, 38);
        assert!(rendered_warn.contains("Collector Warnings"));
        app.show_warnings = false;

        // Expanded details modal renders cleanly
        app.show_details = true;
        let rendered_details = render_to_string(&mut app, 130, 38);
        assert!(rendered_details.contains("Forensic Inspector"));
    }

    #[test]
    fn resizes_smoothly_from_tiny_to_60x18_and_wide_without_panicking() {
        let cfg = CollectorConfig::default();
        let base = generate_demo_baseline(&cfg);
        let curr = generate_demo_current(&cfg);
        let diff = diff_snapshots(&base, &curr, false);
        let mut app = TuiApp::new(curr, Some(diff));

        for (w, h) in [
            (0, 0),
            (10, 4),
            (24, 8),
            (60, 18),
            (80, 24),
            (104, 28),
            (140, 42),
        ] {
            let out = render_to_string(&mut app, w, h);
            if w >= 60 && h >= 18 {
                assert!(out.contains("PersistWatch"), "missing title at {w}x{h}");
                assert!(out.contains("Entries"), "missing entries at {w}x{h}");
            }
            // Test modals at small size 60x18 too
            if w == 60 && h == 18 {
                app.show_details = true;
                let det = render_to_string(&mut app, w, h);
                assert!(det.contains("Forensic Inspector"));
                app.show_details = false;

                app.show_help = true;
                let hlp = render_to_string(&mut app, w, h);
                assert!(hlp.contains("Help"));
                app.show_help = false;

                app.show_warnings = true;
                let wrn = render_to_string(&mut app, w, h);
                assert!(wrn.contains("Warnings"));
                app.show_warnings = false;
            }
        }
    }

    #[test]
    fn sanitizes_ansi_osc52_bidi_and_c0_injections_in_tui_buffer() {
        let evil_name = "safe\x1b]52;c;cHdu\x07_\u{202E}gpj.exe\x1b[31m\r\nFAKE";
        let evil_cmd =
            "\x1b]8;;https://evil.example\x1b\\cmd\x1b]8;;\x1b\\ \u{2066}rtl\u{2069}\0\x07";
        let evil_pub = "Corp\x1b]0;HIJACKED\x07\u{061C}Inc";

        let mut entry = PersistenceEntry::new(
            Category::RunKeys,
            format!("HKCU\\Run\\{evil_name}"),
            evil_name,
        );
        entry.command = Some(evil_cmd.to_string());
        entry.target_path = Some(format!("C:\\مجلد\\🔒\\{evil_name}"));
        entry.evidence = Some(FileEvidence {
            path: "C:\\test.exe".to_string(),
            exists: true,
            size_bytes: Some(42),
            sha256: Some("a".repeat(64)),
            created_at: None,
            modified_at: None,
            age_days: Some(1),
            signature: SignatureInfo {
                status: SignatureStatus::Valid,
                publisher: Some(evil_pub.to_string()),
                issuer: Some(evil_pub.to_string()),
                is_microsoft: false,
                catalog_path: None,
                error_detail: Some("err\x1b[2J\u{202E}detail".to_string()),
            },
        });
        entry
            .metadata
            .insert("key\x1b[31m".to_string(), "val\u{202E}\0".to_string());

        let snap = ScanSnapshot::new(
            Utc::now(),
            "HOST\x1b]0;PWN\x07\u{202E}",
            "windows\x1b[2J",
            "user\0",
            "live",
            vec![Category::RunKeys],
            vec![entry.clone()],
            vec![CollectorWarning {
                category: Category::RunKeys,
                location: evil_name.to_string(),
                message: evil_cmd.to_string(),
            }],
        );

        // Underlying domain data must remain untouched for JSON/diff integrity.
        assert_eq!(snap.entries[0].name, evil_name);

        let mut app = TuiApp::new(snap, None);
        let rendered = render_to_string(&mut app, 132, 36);
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\u{202E}'));
        assert!(!rendered.contains('\u{2066}'));
        assert!(!rendered.contains('\u{061C}'));
        assert!(!rendered.contains('\0'));
        assert!(!rendered.contains('\x07'));
        assert!(!rendered.contains("cHdu"));
        assert!(!rendered.contains("HIJACKED"));
        assert!(rendered.contains("safe_gpj.exe"));

        // Warnings modal also sanitizes cleanly
        app.handle_key(KeyEvent::new(KeyCode::Char('w'), KeyModifiers::NONE));
        let rendered_warn = render_to_string(&mut app, 132, 36);
        assert!(!rendered_warn.contains('\x1b'));
        assert!(!rendered_warn.contains('\u{202E}'));
        assert!(!rendered_warn.contains("cHdu"));
    }

    #[test]
    fn keyboard_controls_end_to_end_render_in_test_backend() {
        let cfg = CollectorConfig::default();
        let base = generate_demo_baseline(&cfg);
        let curr = generate_demo_current(&cfg);
        let diff = diff_snapshots(&base, &curr, false);
        let mut app = TuiApp::new(curr, Some(diff));

        let k = |c| KeyEvent::new(c, KeyModifiers::NONE);
        let _ = render_to_string(&mut app, 128, 34);

        // Tab cycling + number jump + search + risk + unsigned + diff + sort + inspect
        for code in [
            KeyCode::Down,
            KeyCode::Char('j'),
            KeyCode::Up,
            KeyCode::Char('k'),
            KeyCode::End,
            KeyCode::Home,
            KeyCode::Tab,
            KeyCode::BackTab,
            KeyCode::Char('7'),
            KeyCode::Char('1'),
            KeyCode::Char('r'),
            KeyCode::Char('u'),
            KeyCode::Char('d'),
            KeyCode::Char('s'),
            KeyCode::Esc, // clears filters
            KeyCode::Char('/'),
            KeyCode::Char('c'),
            KeyCode::Char('m'),
            KeyCode::Char('d'),
            KeyCode::Enter,
            KeyCode::Enter, // opens details modal
            KeyCode::PageDown,
            KeyCode::PageUp,
            KeyCode::Esc, // closes details modal
            KeyCode::Char('?'),
            KeyCode::Esc,
            KeyCode::Char('w'),
            KeyCode::Esc,
        ] {
            app.handle_key(k(code));
            let _ = render_to_string(&mut app, 128, 34);
        }
        assert!(!app.should_quit);

        // Esc clears search query first, then next Esc quits cleanly
        app.handle_key(k(KeyCode::Esc));
        assert!(!app.should_quit);
        app.handle_key(k(KeyCode::Esc));
        assert!(app.should_quit);
    }
}
