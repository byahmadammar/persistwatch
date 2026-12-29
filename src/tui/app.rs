//! Decoupled state machine for `PersistWatch`'s interactive ratatui TUI.

use std::collections::HashMap;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::widgets::TableState;

use crate::model::{Category, PersistenceEntry, RiskLevel, ScanSnapshot, SignatureStatus};
use crate::sanitize::{is_bidi_control, sanitize_display};
use crate::snapshot::{DiffItem, DiffKind, DiffReport};

const MAX_SEARCH_QUERY_CHARS: usize = 256;

/// Available sorting orders in the TUI entries table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortMode {
    RiskDesc,
    CategoryAsc,
    NameAsc,
    AgeAsc,
    Signature,
}

impl SortMode {
    pub const fn label(self) -> &'static str {
        match self {
            Self::RiskDesc => "Risk ↓",
            Self::CategoryAsc => "Category",
            Self::NameAsc => "Name",
            Self::AgeAsc => "Age ↑",
            Self::Signature => "Signature",
        }
    }

    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::RiskDesc => Self::CategoryAsc,
            Self::CategoryAsc => Self::NameAsc,
            Self::NameAsc => Self::AgeAsc,
            Self::AgeAsc => Self::Signature,
            Self::Signature => Self::RiskDesc,
        }
    }
}

/// Unified row displayed in the TUI table (combining a `PersistenceEntry` with
/// optional baseline `DiffItem` context).
#[derive(Debug, Clone)]
pub struct DisplayRow {
    pub entry: PersistenceEntry,
    pub diff: Option<DiffItem>,
    pub effective_risk: RiskLevel,
}

impl DisplayRow {
    pub fn diff_kind(&self) -> Option<DiffKind> {
        self.diff.as_ref().map(|d| d.kind)
    }
}

/// Interactive TUI application state.
pub struct TuiApp {
    pub snapshot: ScanSnapshot,
    pub diff: Option<DiffReport>,
    all_rows: Vec<DisplayRow>,
    filtered_indices: Vec<usize>,
    pub selected_tab: usize,
    pub min_risk: RiskLevel,
    pub only_unsigned: bool,
    pub only_diff_changes: bool,
    pub sort_mode: SortMode,
    pub search_query: String,
    pub search_active: bool,
    pub table_state: TableState,
    pub detail_scroll: u16,
    pub warnings_scroll: u16,
    pub help_scroll: u16,
    pub detail_scroll_limit: Option<u16>,
    pub warnings_scroll_limit: Option<u16>,
    pub help_scroll_limit: Option<u16>,
    pub show_details: bool,
    pub show_help: bool,
    pub show_warnings: bool,
    pub status_notice: Option<String>,
    pub should_quit: bool,
}

impl TuiApp {
    /// Initializes TUI state from a `ScanSnapshot` and optional `DiffReport`.
    pub fn new(snapshot: ScanSnapshot, diff: Option<DiffReport>) -> Self {
        let mut diff_map: HashMap<String, DiffItem> = HashMap::new();
        let mut removed_items: Vec<DiffItem> = Vec::new();

        if let Some(ref d) = diff {
            for item in &d.items {
                if item.kind == DiffKind::Removed {
                    removed_items.push(item.clone());
                } else {
                    diff_map.insert(item.id.clone(), item.clone());
                }
            }
        }

        let mut all_rows: Vec<DisplayRow> = snapshot
            .entries
            .iter()
            .cloned()
            .map(|entry| {
                let d = diff_map.remove(&entry.id);
                let effective_risk = d.as_ref().map_or(entry.risk_level, |di| {
                    di.effective_risk.max(entry.risk_level)
                });
                DisplayRow {
                    entry,
                    diff: d,
                    effective_risk,
                }
            })
            .collect();

        // Append removed items from baseline so analysts can inspect deletions in diff mode.
        for rem in removed_items {
            if let Some(base_entry) = rem.baseline.clone() {
                let effective_risk = rem.effective_risk;
                all_rows.push(DisplayRow {
                    entry: base_entry,
                    diff: Some(rem),
                    effective_risk,
                });
            }
        }

        let mut app = Self {
            snapshot,
            diff,
            all_rows,
            filtered_indices: Vec::new(),
            selected_tab: 0,
            min_risk: RiskLevel::Clean,
            only_unsigned: false,
            only_diff_changes: false,
            sort_mode: SortMode::RiskDesc,
            search_query: String::new(),
            search_active: false,
            table_state: TableState::default(),
            detail_scroll: 0,
            warnings_scroll: 0,
            help_scroll: 0,
            detail_scroll_limit: None,
            warnings_scroll_limit: None,
            help_scroll_limit: None,
            show_details: false,
            show_help: false,
            show_warnings: false,
            status_notice: None,
            should_quit: false,
        };
        app.recompute_filter();
        app
    }

    /// Returns the category selected by the current tab (`None` = All).
    pub fn active_category(&self) -> Option<Category> {
        if self.selected_tab == 0 {
            None
        } else {
            Category::all().get(self.selected_tab - 1).copied()
        }
    }

    /// Returns `true` if any filter or non-default category tab is currently active.
    pub fn has_active_filters(&self) -> bool {
        !self.search_query.is_empty()
            || self.min_risk != RiskLevel::Clean
            || self.only_unsigned
            || self.only_diff_changes
            || self.selected_tab != 0
    }

    /// Counts total entries matching a given category tab.
    pub fn tab_count(&self, tab_idx: usize) -> usize {
        if tab_idx == 0 {
            self.all_rows.len()
        } else if let Some(&cat) = Category::all().get(tab_idx - 1) {
            self.all_rows
                .iter()
                .filter(|r| r.entry.category == cat)
                .count()
        } else {
            0
        }
    }

    /// Returns the currently visible filtered rows in sort order.
    pub fn visible_rows(&self) -> Vec<&DisplayRow> {
        self.filtered_indices
            .iter()
            .filter_map(|&idx| self.all_rows.get(idx))
            .collect()
    }

    /// Returns the currently selected row, if any.
    pub fn selected_row(&self) -> Option<&DisplayRow> {
        let sel = self.table_state.selected()?;
        let idx = *self.filtered_indices.get(sel)?;
        self.all_rows.get(idx)
    }

    /// Total number of unfiltered rows loaded in the UI.
    pub fn total_rows(&self) -> usize {
        self.all_rows.len()
    }

    /// Number of currently visible rows after filters.
    pub fn visible_count(&self) -> usize {
        self.filtered_indices.len()
    }

    /// Re-evaluates all active filters and sort order, clamping selection cleanly.
    pub fn recompute_filter(&mut self) {
        let cat_filter = self.active_category();
        let query = self.search_query.trim().to_lowercase();

        let mut indices: Vec<usize> = self
            .all_rows
            .iter()
            .enumerate()
            .filter(|(_, row)| {
                if let Some(cat) = cat_filter {
                    if row.entry.category != cat {
                        return false;
                    }
                }
                if row.effective_risk < self.min_risk {
                    return false;
                }
                if self.only_unsigned {
                    let concerning = row
                        .entry
                        .signature_status()
                        .is_some_and(SignatureStatus::is_concerning);
                    if !concerning {
                        return false;
                    }
                }
                if self.only_diff_changes {
                    let is_changed = row.diff_kind().is_some_and(|k| k != DiffKind::Unchanged);
                    if !is_changed {
                        return false;
                    }
                }
                query.is_empty() || row_matches_query(row, &query)
            })
            .map(|(idx, _)| idx)
            .collect();

        let rows = &self.all_rows;
        match self.sort_mode {
            SortMode::RiskDesc => indices.sort_by(|&a, &b| {
                rows[b]
                    .effective_risk
                    .cmp(&rows[a].effective_risk)
                    .then_with(|| rows[b].entry.risk_score.cmp(&rows[a].entry.risk_score))
                    .then_with(|| rows[a].entry.category.cmp(&rows[b].entry.category))
                    .then_with(|| rows[a].entry.name.cmp(&rows[b].entry.name))
            }),
            SortMode::CategoryAsc => indices.sort_by(|&a, &b| {
                rows[a]
                    .entry
                    .category
                    .cmp(&rows[b].entry.category)
                    .then_with(|| rows[b].effective_risk.cmp(&rows[a].effective_risk))
                    .then_with(|| rows[a].entry.name.cmp(&rows[b].entry.name))
            }),
            SortMode::NameAsc => indices.sort_by(|&a, &b| {
                sanitize_display(&rows[a].entry.name)
                    .to_lowercase()
                    .cmp(&sanitize_display(&rows[b].entry.name).to_lowercase())
            }),
            SortMode::AgeAsc => indices.sort_by(|&a, &b| {
                let age_a = rows[a].entry.age_days().unwrap_or(i64::MAX);
                let age_b = rows[b].entry.age_days().unwrap_or(i64::MAX);
                age_a
                    .cmp(&age_b)
                    .then_with(|| rows[b].effective_risk.cmp(&rows[a].effective_risk))
            }),
            SortMode::Signature => indices.sort_by(|&a, &b| {
                let sig_a = rows[a]
                    .entry
                    .signature_status()
                    .map_or("zzz", SignatureStatus::label);
                let sig_b = rows[b]
                    .entry
                    .signature_status()
                    .map_or("zzz", SignatureStatus::label);
                sig_a
                    .cmp(sig_b)
                    .then_with(|| rows[b].effective_risk.cmp(&rows[a].effective_risk))
            }),
        }

        self.filtered_indices = indices;
        if self.filtered_indices.is_empty() {
            self.table_state.select(None);
            self.show_details = false;
        } else {
            let current = self.table_state.selected().unwrap_or(0);
            self.table_state
                .select(Some(current.min(self.filtered_indices.len() - 1)));
        }
        self.detail_scroll = 0;
        self.detail_scroll_limit = None;
    }

    /// Processes a single keyboard event and updates TUI state.
    pub fn handle_key(&mut self, key: KeyEvent) {
        // Ctrl+C always exits cleanly regardless of modal or search focus.
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return;
        }

        self.status_notice = None;

        // 1. Help modal
        if self.show_help {
            match key.code {
                KeyCode::Esc | KeyCode::Char('?' | 'q') => {
                    self.show_help = false;
                    self.help_scroll = 0;
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.help_scroll =
                        clamp_scroll(self.help_scroll.saturating_add(1), self.help_scroll_limit);
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.help_scroll = self.help_scroll.saturating_sub(1);
                }
                KeyCode::PageDown | KeyCode::Char('J') => {
                    self.help_scroll =
                        clamp_scroll(self.help_scroll.saturating_add(5), self.help_scroll_limit);
                }
                KeyCode::PageUp | KeyCode::Char('K') => {
                    self.help_scroll = self.help_scroll.saturating_sub(5);
                }
                KeyCode::Home | KeyCode::Char('g') => {
                    self.help_scroll = 0;
                }
                KeyCode::End | KeyCode::Char('G') => {
                    if let Some(lim) = self.help_scroll_limit {
                        self.help_scroll = lim;
                    }
                }
                _ => {}
            }
            return;
        }

        // 2. Collector warnings modal
        if self.show_warnings {
            match key.code {
                KeyCode::Esc | KeyCode::Char('w' | 'q') => {
                    self.show_warnings = false;
                    self.warnings_scroll = 0;
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.warnings_scroll = clamp_scroll(
                        self.warnings_scroll.saturating_add(1),
                        self.warnings_scroll_limit,
                    );
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.warnings_scroll = self.warnings_scroll.saturating_sub(1);
                }
                KeyCode::PageDown | KeyCode::Char('J') => {
                    self.warnings_scroll = clamp_scroll(
                        self.warnings_scroll.saturating_add(5),
                        self.warnings_scroll_limit,
                    );
                }
                KeyCode::PageUp | KeyCode::Char('K') => {
                    self.warnings_scroll = self.warnings_scroll.saturating_sub(5);
                }
                KeyCode::Home | KeyCode::Char('g') => {
                    self.warnings_scroll = 0;
                }
                KeyCode::End | KeyCode::Char('G') => {
                    if let Some(lim) = self.warnings_scroll_limit {
                        self.warnings_scroll = lim;
                    }
                }
                _ => {}
            }
            return;
        }

        // 3. Expanded forensic details overlay (Enter / i)
        if self.show_details {
            match key.code {
                KeyCode::Esc | KeyCode::Enter | KeyCode::Char('i' | 'q') => {
                    self.show_details = false;
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.detail_scroll = clamp_scroll(
                        self.detail_scroll.saturating_add(1),
                        self.detail_scroll_limit,
                    );
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.detail_scroll = self.detail_scroll.saturating_sub(1);
                }
                KeyCode::PageDown | KeyCode::Char('J') => {
                    self.detail_scroll = clamp_scroll(
                        self.detail_scroll.saturating_add(5),
                        self.detail_scroll_limit,
                    );
                }
                KeyCode::PageUp | KeyCode::Char('K') => {
                    self.detail_scroll = self.detail_scroll.saturating_sub(5);
                }
                KeyCode::Home | KeyCode::Char('g') => {
                    self.detail_scroll = 0;
                }
                KeyCode::End | KeyCode::Char('G') => {
                    if let Some(lim) = self.detail_scroll_limit {
                        self.detail_scroll = lim;
                    }
                }
                KeyCode::Right | KeyCode::Char('n') => self.move_down(),
                KeyCode::Left | KeyCode::Char('p') => self.move_up(),
                KeyCode::Char('?') => {
                    self.help_scroll = 0;
                    self.show_help = true;
                }
                _ => {}
            }
            return;
        }

        // 4. Active search prompt mode (/)
        if self.search_active {
            if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('u') {
                self.search_query.clear();
                self.recompute_filter();
                return;
            }
            match key.code {
                KeyCode::Esc => {
                    self.search_active = false;
                    self.search_query.clear();
                    self.recompute_filter();
                }
                KeyCode::Enter => {
                    self.search_active = false;
                }
                KeyCode::Backspace => {
                    self.search_query.pop();
                    self.recompute_filter();
                }
                KeyCode::Char(c)
                    if !key.modifiers.contains(KeyModifiers::CONTROL)
                        && !key.modifiers.contains(KeyModifiers::ALT)
                        && !c.is_control()
                        && !is_bidi_control(c)
                        && self.search_query.chars().count() < MAX_SEARCH_QUERY_CHARS =>
                {
                    self.search_query.push(c);
                    self.recompute_filter();
                }
                _ => {}
            }
            return;
        }

        let tab_count = Category::all().len() + 1;

        match key.code {
            KeyCode::Char('q') => self.should_quit = true,
            KeyCode::Char('?') => {
                self.help_scroll = 0;
                self.help_scroll_limit = None;
                self.show_help = true;
            }
            KeyCode::Char('w') => {
                self.warnings_scroll = 0;
                self.warnings_scroll_limit = None;
                self.show_warnings = true;
            }
            KeyCode::Enter | KeyCode::Char('i') => {
                if self.selected_row().is_some() {
                    self.detail_scroll = 0;
                    self.detail_scroll_limit = None;
                    self.show_details = true;
                } else {
                    self.status_notice = Some("No entry selected to inspect".to_string());
                }
            }
            KeyCode::Char('/') => {
                self.search_active = true;
            }
            KeyCode::Esc => {
                if self.has_active_filters() {
                    self.search_query.clear();
                    self.min_risk = RiskLevel::Clean;
                    self.only_unsigned = false;
                    self.only_diff_changes = false;
                    self.selected_tab = 0;
                    self.recompute_filter();
                    self.status_notice = Some("Filters reset".to_string());
                } else {
                    self.should_quit = true;
                }
            }
            KeyCode::Down | KeyCode::Char('j') => self.move_down(),
            KeyCode::Up | KeyCode::Char('k') => self.move_up(),
            KeyCode::Home | KeyCode::Char('g') => {
                if !self.filtered_indices.is_empty() {
                    self.table_state.select(Some(0));
                    self.detail_scroll = 0;
                    self.detail_scroll_limit = None;
                }
            }
            KeyCode::End | KeyCode::Char('G') => {
                if !self.filtered_indices.is_empty() {
                    self.table_state
                        .select(Some(self.filtered_indices.len() - 1));
                    self.detail_scroll = 0;
                    self.detail_scroll_limit = None;
                }
            }
            KeyCode::Char('J') | KeyCode::PageDown => {
                self.detail_scroll = clamp_scroll(
                    self.detail_scroll.saturating_add(3),
                    self.detail_scroll_limit,
                );
            }
            KeyCode::Char('K') | KeyCode::PageUp => {
                self.detail_scroll = self.detail_scroll.saturating_sub(3);
            }
            KeyCode::Tab | KeyCode::Right | KeyCode::Char('l') => {
                self.selected_tab = (self.selected_tab + 1) % tab_count;
                self.recompute_filter();
            }
            KeyCode::BackTab | KeyCode::Left | KeyCode::Char('h') => {
                self.selected_tab = (self.selected_tab + tab_count - 1) % tab_count;
                self.recompute_filter();
            }
            KeyCode::Char('r') => {
                self.min_risk = match self.min_risk {
                    RiskLevel::Clean => RiskLevel::Low,
                    RiskLevel::Low => RiskLevel::Medium,
                    RiskLevel::Medium => RiskLevel::High,
                    RiskLevel::High => RiskLevel::Critical,
                    RiskLevel::Critical => RiskLevel::Clean,
                };
                self.recompute_filter();
            }
            KeyCode::Char('u') => {
                self.only_unsigned = !self.only_unsigned;
                self.recompute_filter();
            }
            KeyCode::Char('d') => {
                if self.diff.is_some() {
                    self.only_diff_changes = !self.only_diff_changes;
                    self.recompute_filter();
                } else {
                    self.status_notice =
                        Some("No baseline loaded (pass --baseline or --baseline-demo)".to_string());
                }
            }
            KeyCode::Char('s') => {
                self.sort_mode = self.sort_mode.next();
                self.recompute_filter();
            }
            KeyCode::Char(c @ '1'..='8') => {
                let idx = (c as usize) - ('1' as usize);
                if idx < tab_count {
                    self.selected_tab = idx;
                    self.recompute_filter();
                }
            }
            _ => {}
        }
    }

    fn move_down(&mut self) {
        let len = self.filtered_indices.len();
        if len == 0 {
            self.table_state.select(None);
            return;
        }
        let cur = self.table_state.selected().unwrap_or(0);
        let next = cur.saturating_add(1).min(len - 1);
        self.table_state.select(Some(next));
        self.detail_scroll = 0;
        self.detail_scroll_limit = None;
    }

    fn move_up(&mut self) {
        if self.filtered_indices.is_empty() {
            self.table_state.select(None);
            return;
        }
        let cur = self.table_state.selected().unwrap_or(0);
        self.table_state.select(Some(cur.saturating_sub(1)));
        self.detail_scroll = 0;
        self.detail_scroll_limit = None;
    }
}

fn clamp_scroll(next: u16, limit: Option<u16>) -> u16 {
    limit.map_or(next, |lim| next.min(lim))
}

fn field_matches(field: &str, q: &str) -> bool {
    field.to_lowercase().contains(q) || sanitize_display(field).to_lowercase().contains(q)
}

fn row_matches_query(row: &DisplayRow, q: &str) -> bool {
    let e = &row.entry;
    if field_matches(&e.name, q)
        || field_matches(&e.location, q)
        || e.category.display_name().to_lowercase().contains(q)
        || e.category.short_label().to_lowercase().contains(q)
        || e.command.as_deref().is_some_and(|c| field_matches(c, q))
        || e.arguments.as_deref().is_some_and(|a| field_matches(a, q))
        || e.target_path
            .as_deref()
            .is_some_and(|t| field_matches(t, q))
        || e.publisher().is_some_and(|p| field_matches(p, q))
        || e.sha256().is_some_and(|h| field_matches(h, q))
        || e.evidence
            .as_ref()
            .and_then(|ev| ev.signature.issuer.as_deref())
            .is_some_and(|i| field_matches(i, q))
    {
        return true;
    }

    for (k, v) in &e.metadata {
        if field_matches(k, q) || field_matches(v, q) {
            return true;
        }
    }

    for hint in &e.risk_hints {
        if field_matches(&hint.title, q)
            || field_matches(&hint.code, q)
            || field_matches(&hint.description, q)
            || hint
                .mitre_attack
                .as_deref()
                .is_some_and(|m| field_matches(m, q))
        {
            return true;
        }
    }

    if let Some(d) = &row.diff {
        if d.kind.label().to_lowercase().contains(q) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::CollectorConfig;
    use crate::demo::{generate_demo_baseline, generate_demo_current};
    use crate::snapshot::diff_snapshots;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[test]
    fn tui_app_navigation_filtering_search_and_diff_toggle() {
        let cfg = CollectorConfig::default();
        let base = generate_demo_baseline(&cfg);
        let curr = generate_demo_current(&cfg);
        let diff = diff_snapshots(&base, &curr, false);

        let mut app = TuiApp::new(curr, Some(diff));
        let total = app.visible_count();
        assert!(total >= 10);

        // Toggle diff-only filter
        app.handle_key(key(KeyCode::Char('d')));
        assert!(app.only_diff_changes);
        assert!(app.visible_count() < total);
        assert!(app.visible_count() > 0);

        // Reset with Esc
        app.handle_key(key(KeyCode::Esc));
        assert!(!app.only_diff_changes);
        assert!(!app.should_quit);
        assert_eq!(app.visible_count(), total);

        // Search for sethc
        app.handle_key(key(KeyCode::Char('/')));
        for ch in "sethc".chars() {
            app.handle_key(key(KeyCode::Char(ch)));
        }
        app.handle_key(key(KeyCode::Enter));
        assert_eq!(app.visible_count(), 1);
        assert!(app.selected_row().unwrap().entry.name.contains("sethc"));

        // Enter opens expanded details view and Esc closes it
        app.handle_key(key(KeyCode::Enter));
        assert!(app.show_details);
        app.handle_key(key(KeyCode::Esc));
        assert!(!app.show_details);
        assert!(!app.should_quit);

        // Help modal toggle and quit
        app.handle_key(key(KeyCode::Char('?')));
        assert!(app.show_help);
        app.handle_key(key(KeyCode::Esc));
        assert!(!app.show_help);
        app.handle_key(key(KeyCode::Char('q')));
        assert!(app.should_quit);
    }

    #[test]
    fn tui_app_tabs_sorting_scrolling_warnings_and_ctrl_c() {
        let cfg = CollectorConfig::default();
        let curr = generate_demo_current(&cfg);
        let mut app = TuiApp::new(curr, None);

        // Pressing 'd' with no baseline surfaces helpful status notice instead of silent dead key
        app.handle_key(key(KeyCode::Char('d')));
        assert!(!app.only_diff_changes);
        assert!(app.status_notice.is_some());

        // Cycle through all 5 sort modes cleanly
        for _ in 0..5 {
            app.handle_key(key(KeyCode::Char('s')));
        }
        assert_eq!(app.sort_mode, SortMode::RiskDesc);

        // Switch tabs via number key '7' (IFEO) and back via '1'
        app.handle_key(key(KeyCode::Char('7')));
        assert_eq!(app.active_category(), Some(Category::Ifeo));
        assert_eq!(app.visible_count(), 1);

        app.handle_key(key(KeyCode::Char('1')));
        assert_eq!(app.active_category(), None);

        // Move down/up/end/home and scroll detail panel
        app.handle_key(key(KeyCode::Char('j')));
        assert_eq!(app.table_state.selected(), Some(1));
        app.handle_key(key(KeyCode::Char('k')));
        assert_eq!(app.table_state.selected(), Some(0));
        app.handle_key(key(KeyCode::Char('J')));
        assert_eq!(app.detail_scroll, 3);
        app.handle_key(key(KeyCode::Char('K')));
        assert_eq!(app.detail_scroll, 0);

        // Toggle unsigned-only and min-risk cycle
        app.handle_key(key(KeyCode::Char('u')));
        assert!(app.only_unsigned);
        app.handle_key(key(KeyCode::Char('r')));
        assert_eq!(app.min_risk, RiskLevel::Low);

        // Warnings modal toggle & vertical scrolling
        app.handle_key(key(KeyCode::Char('w')));
        assert!(app.show_warnings);
        assert_eq!(app.warnings_scroll, 0);
        app.handle_key(key(KeyCode::Char('j')));
        assert_eq!(app.warnings_scroll, 1);
        app.handle_key(key(KeyCode::PageDown));
        assert_eq!(app.warnings_scroll, 6);
        app.handle_key(key(KeyCode::Char('k')));
        assert_eq!(app.warnings_scroll, 5);
        app.handle_key(key(KeyCode::Home));
        assert_eq!(app.warnings_scroll, 0);
        app.handle_key(key(KeyCode::Esc));
        assert!(!app.show_warnings);

        // Ctrl+C exits
        app.handle_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
        assert!(app.should_quit);
    }

    #[test]
    fn esc_clears_filters_first_then_quits_when_clean() {
        let cfg = CollectorConfig::default();
        let curr = generate_demo_current(&cfg);
        let mut app = TuiApp::new(curr, None);

        // Switch to tab 2 (RunKeys)
        app.handle_key(key(KeyCode::Char('2')));
        assert_eq!(app.selected_tab, 1);
        assert!(app.has_active_filters());

        // First Esc clears filters and tab back to All
        app.handle_key(key(KeyCode::Esc));
        assert_eq!(app.selected_tab, 0);
        assert!(!app.has_active_filters());
        assert!(!app.should_quit);

        // Second Esc when already clean quits cleanly
        app.handle_key(key(KeyCode::Esc));
        assert!(app.should_quit);
    }

    #[test]
    fn search_ignores_control_and_bidi_chars_and_supports_ctrl_u() {
        let cfg = CollectorConfig::default();
        let curr = generate_demo_current(&cfg);
        let mut app = TuiApp::new(curr, None);

        app.handle_key(key(KeyCode::Char('/')));
        app.handle_key(key(KeyCode::Char('a')));
        app.handle_key(key(KeyCode::Char('\u{202E}')));
        app.handle_key(key(KeyCode::Char('\x1b')));
        app.handle_key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::ALT));
        assert_eq!(app.search_query, "a");

        app.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        assert_eq!(app.search_query, "");
        assert!(app.search_active);

        app.handle_key(key(KeyCode::Esc));
        assert!(!app.search_active);
    }

    #[test]
    fn details_overlay_supports_next_prev_and_scrolling() {
        let cfg = CollectorConfig::default();
        let curr = generate_demo_current(&cfg);
        let mut app = TuiApp::new(curr, None);

        app.handle_key(key(KeyCode::Enter));
        assert!(app.show_details);
        assert_eq!(app.table_state.selected(), Some(0));

        app.handle_key(key(KeyCode::Char('j')));
        assert_eq!(app.detail_scroll, 1);
        app.handle_key(key(KeyCode::Char('n')));
        assert_eq!(app.table_state.selected(), Some(1));
        assert_eq!(app.detail_scroll, 0);
        app.handle_key(key(KeyCode::Char('p')));
        assert_eq!(app.table_state.selected(), Some(0));

        app.handle_key(key(KeyCode::Enter));
        assert!(!app.show_details);
    }
}
