//! Decoupled state machine for `PersistWatch`'s interactive ratatui TUI.

use std::collections::HashMap;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::widgets::TableState;

use crate::model::{Category, PersistenceEntry, RiskLevel, ScanSnapshot, SignatureStatus};
use crate::snapshot::{DiffItem, DiffKind, DiffReport};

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
    pub show_help: bool,
    pub show_warnings: bool,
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
            show_help: false,
            show_warnings: false,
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
        let query = self.search_query.trim().to_ascii_lowercase();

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
                rows[a]
                    .entry
                    .name
                    .to_ascii_lowercase()
                    .cmp(&rows[b].entry.name.to_ascii_lowercase())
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
        } else {
            let current = self.table_state.selected().unwrap_or(0);
            self.table_state
                .select(Some(current.min(self.filtered_indices.len() - 1)));
        }
        self.detail_scroll = 0;
    }

    /// Processes a single keyboard event and updates TUI state.
    pub fn handle_key(&mut self, key: KeyEvent) {
        // Ctrl+C always exits cleanly.
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return;
        }

        // Modal overlays consume Escape / toggle / scroll keys first.
        if self.show_help {
            if matches!(key.code, KeyCode::Esc | KeyCode::Char('?' | 'q')) {
                self.show_help = false;
            }
            return;
        }
        if self.show_warnings {
            match key.code {
                KeyCode::Esc | KeyCode::Char('w' | 'q') => self.show_warnings = false,
                KeyCode::Down | KeyCode::Char('j') => {
                    self.warnings_scroll = self.warnings_scroll.saturating_add(1);
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.warnings_scroll = self.warnings_scroll.saturating_sub(1);
                }
                KeyCode::PageDown | KeyCode::Char('J') => {
                    self.warnings_scroll = self.warnings_scroll.saturating_add(5);
                }
                KeyCode::PageUp | KeyCode::Char('K') => {
                    self.warnings_scroll = self.warnings_scroll.saturating_sub(5);
                }
                KeyCode::Home | KeyCode::Char('g') => {
                    self.warnings_scroll = 0;
                }
                _ => {}
            }
            return;
        }

        // Active search prompt mode.
        if self.search_active {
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
                KeyCode::Char(c) => {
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
            KeyCode::Char('?') => self.show_help = true,
            KeyCode::Char('w') => {
                self.warnings_scroll = 0;
                self.show_warnings = true;
            }
            KeyCode::Char('/') => {
                self.search_active = true;
            }
            KeyCode::Esc => {
                if !self.search_query.is_empty()
                    || self.min_risk != RiskLevel::Clean
                    || self.only_unsigned
                    || self.only_diff_changes
                {
                    self.search_query.clear();
                    self.min_risk = RiskLevel::Clean;
                    self.only_unsigned = false;
                    self.only_diff_changes = false;
                    self.recompute_filter();
                }
            }
            KeyCode::Down | KeyCode::Char('j') => self.move_down(),
            KeyCode::Up | KeyCode::Char('k') => self.move_up(),
            KeyCode::Home | KeyCode::Char('g') => {
                if !self.filtered_indices.is_empty() {
                    self.table_state.select(Some(0));
                    self.detail_scroll = 0;
                }
            }
            KeyCode::End | KeyCode::Char('G') => {
                if !self.filtered_indices.is_empty() {
                    self.table_state
                        .select(Some(self.filtered_indices.len() - 1));
                    self.detail_scroll = 0;
                }
            }
            KeyCode::Char('J') | KeyCode::PageDown => {
                self.detail_scroll = self.detail_scroll.saturating_add(3);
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
            KeyCode::Char('d') if self.diff.is_some() => {
                self.only_diff_changes = !self.only_diff_changes;
                self.recompute_filter();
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
    }

    fn move_up(&mut self) {
        if self.filtered_indices.is_empty() {
            self.table_state.select(None);
            return;
        }
        let cur = self.table_state.selected().unwrap_or(0);
        self.table_state.select(Some(cur.saturating_sub(1)));
        self.detail_scroll = 0;
    }
}

fn row_matches_query(row: &DisplayRow, q: &str) -> bool {
    let e = &row.entry;
    if e.name.to_ascii_lowercase().contains(q)
        || e.location.to_ascii_lowercase().contains(q)
        || e.category.display_name().to_ascii_lowercase().contains(q)
        || e.command
            .as_deref()
            .is_some_and(|c| c.to_ascii_lowercase().contains(q))
        || e.target_path
            .as_deref()
            .is_some_and(|t| t.to_ascii_lowercase().contains(q))
        || e.publisher()
            .is_some_and(|p| p.to_ascii_lowercase().contains(q))
        || e.sha256()
            .is_some_and(|h| h.to_ascii_lowercase().contains(q))
    {
        return true;
    }

    for hint in &e.risk_hints {
        if hint.title.to_ascii_lowercase().contains(q)
            || hint.code.to_ascii_lowercase().contains(q)
            || hint
                .mitre_attack
                .as_deref()
                .is_some_and(|m| m.to_ascii_lowercase().contains(q))
        {
            return true;
        }
    }

    if let Some(d) = &row.diff {
        if d.kind.label().to_ascii_lowercase().contains(q) {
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
        assert_eq!(app.visible_count(), total);

        // Search for sethc
        app.handle_key(key(KeyCode::Char('/')));
        for ch in "sethc".chars() {
            app.handle_key(key(KeyCode::Char(ch)));
        }
        app.handle_key(key(KeyCode::Enter));
        assert_eq!(app.visible_count(), 1);
        assert!(app.selected_row().unwrap().entry.name.contains("sethc"));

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

        // Cycle through all 5 sort modes cleanly
        for _ in 0..5 {
            app.handle_key(key(KeyCode::Char('s')));
        }
        assert_eq!(app.sort_mode, SortMode::RiskDesc);

        // Switch tabs via number key '7' (IFEO) and back via Tab / BackTab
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
}
