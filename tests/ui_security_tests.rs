//! Comprehensive UI controls, rendering, UTF-8 panic-immunity, HTML XSS/CSP,
//! and `BiDi`/ANSI/OSC/C0/C1 security test suite for `PersistWatch`.

use chrono::Utc;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use persistwatch::collectors::CollectorConfig;
use persistwatch::demo::{generate_demo_baseline, generate_demo_current};
use persistwatch::model::{
    Category, CollectorWarning, FileEvidence, PersistenceEntry, RiskHint, RiskLevel, ScanSnapshot,
    SignatureInfo, SignatureStatus,
};
use persistwatch::redact::redact_text;
use persistwatch::report::html::{render_diff_html, render_snapshot_html, REPORT_CSP};
use persistwatch::report::json::render_snapshot_json;
use persistwatch::report::table::{
    render_diff_table, render_diff_table_styled, render_snapshot_table,
    render_snapshot_table_styled,
};
use persistwatch::sanitize::{has_unsafe_display_chars, sanitize_and_truncate, sanitize_display};
use persistwatch::snapshot::diff_snapshots;
use persistwatch::tui::app::{SortMode, TuiApp};
use persistwatch::tui::ui;
use ratatui::backend::TestBackend;
use ratatui::Terminal;

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn ctrl(c: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
}

fn render_tui_text(app: &mut TuiApp, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("create TestBackend terminal");
    terminal
        .draw(|f| ui::render(f, app))
        .expect("render TUI frame");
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

fn build_adversarial_snapshot() -> ScanSnapshot {
    let osc52 = "\x1b]52;c;cHduZWQ=\x07";
    let osc8 = "\x1b]8;;https://evil.invalid\x1b\\ClickHere\x1b]8;;\x1b\\";
    let osc0 = "\x1b]0;HIJACKED_TITLE\x07";
    let csi = "\x1b[31;1m\x1b[2J\x1b[H";
    let dcs = "\x1bP1$r0m\x1b\\";
    let c1 = "\u{009B}31m\u{009D}0;C1TITLE\u{009C}\u{0090}C1DCS\u{009C}";
    let bidi = concat!(
        "\u{061C}",
        "\u{200E}\u{200F}",
        "\u{202A}\u{202B}\u{202C}\u{202D}\u{202E}",
        "\u{2066}\u{2067}\u{2068}\u{2069}",
    );
    let controls = "\0\x07\x08\x7F\u{0085}\r\nSPOOFED_ROW\tTAB";
    let xss = r#"</style></title><script>alert('pwn')</script><svg/onload="evil()">"#;

    let payload = format!("alpha{osc52}{osc8}{osc0}{csi}{dcs}{c1}{bidi}{controls}{xss}omega");

    let mut entry = PersistenceEntry::new(
        Category::RunKeys,
        format!(r"HKCU\Software\Run\{payload}"),
        payload.clone(),
    );
    entry.command = Some(format!(r"cmd.exe /c {payload}"));
    entry.arguments = Some(format!("--arg {payload}"));
    entry.target_path = Some(format!(r"C:\Users\Public\{payload}.exe"));
    entry.evidence = Some(FileEvidence {
        path: format!(r"C:\Users\Public\{payload}.exe"),
        exists: true,
        size_bytes: Some(2048),
        sha256: Some(format!("deadbeef{payload}")),
        created_at: Some(Utc::now()),
        modified_at: Some(Utc::now()),
        age_days: Some(0),
        signature: SignatureInfo {
            status: SignatureStatus::Invalid,
            publisher: Some(format!("Signer {payload}")),
            issuer: Some(format!("Issuer {payload}")),
            is_microsoft: false,
            catalog_path: Some(format!(r"C:\Windows\CatRoot\{payload}.cat")),
            error_detail: Some(format!("TrustError {payload}")),
        },
    });
    entry.risk_level = RiskLevel::Critical;
    entry.risk_score = 100;
    entry.risk_hints.push(RiskHint::new(
        format!("CODE_{payload}"),
        RiskLevel::Critical,
        format!("Title {payload}"),
        format!("Desc {payload}"),
        Some(&format!("T1547_{payload}")),
    ));
    entry
        .metadata
        .insert(format!("meta_k_{payload}"), format!("meta_v_{payload}"));

    ScanSnapshot::new(
        Utc::now(),
        format!("HOST_{payload}"),
        format!("OS_{payload}"),
        format!("USER_{payload}"),
        format!("MODE_{payload}"),
        vec![Category::RunKeys],
        vec![entry],
        vec![CollectorWarning {
            category: Category::RunKeys,
            location: format!("WARN_LOC_{payload}"),
            message: format!("WARN_MSG_{payload}"),
        }],
    )
}

#[test]
fn display_sanitizer_strips_all_bidi_ansi_osc_c0_c1_while_preserving_underlying_data() {
    let snap = build_adversarial_snapshot();
    let empty = ScanSnapshot::new(
        Utc::now(),
        "BASE-HOST",
        "windows",
        "user",
        "live",
        vec![Category::RunKeys],
        vec![],
        vec![],
    );
    let diff = diff_snapshots(&empty, &snap, false);

    // 1. Underlying domain data and JSON export remain completely untouched for diff/forensic integrity.
    let json = render_snapshot_json(&snap).expect("serialize snapshot json");
    assert!(snap.entries[0].name.contains('\u{202E}'));
    assert!(snap.entries[0].name.contains("\x1b]52;c;cHduZWQ=\x07"));
    assert!(json.contains("\\u001b]52;c;cHduZWQ=\\u0007"));
    assert!(diff.items[0].name.contains('\u{202E}'));

    // 2. CLI Tables (snapshot & diff): zero ESC, zero BiDi, zero NUL/BEL/DEL/C1, zero OSC payloads.
    for table_out in [render_snapshot_table(&snap), render_diff_table(&diff)] {
        assert!(!table_out.contains('\x1b'), "raw ESC leaked in CLI table");
        assert!(!table_out.contains('\0'), "NUL leaked in CLI table");
        assert!(!table_out.contains('\x07'), "BEL leaked in CLI table");
        assert!(!table_out.contains('\x7F'), "DEL leaked in CLI table");
        assert!(!table_out.contains('\u{061C}'), "ALM leaked in CLI table");
        assert!(!table_out.contains('\u{200E}'), "LRM leaked in CLI table");
        assert!(!table_out.contains('\u{200F}'), "RLM leaked in CLI table");
        assert!(!table_out.contains('\u{202E}'), "RLO leaked in CLI table");
        assert!(!table_out.contains('\u{2066}'), "LRI leaked in CLI table");
        assert!(!table_out.contains('\u{2069}'), "PDI leaked in CLI table");
        assert!(!table_out.contains("cHduZWQ="), "OSC 52 payload leaked");
        assert!(!table_out.contains("HIJACKED_TITLE"), "OSC 0 title leaked");
        assert!(!table_out.contains("C1TITLE"), "C1 OSC payload leaked");
        assert!(!table_out.contains("C1DCS"), "C1 DCS payload leaked");
    }

    // 3. TUI TestBackend (main dashboard, expanded details overlay, warnings modal).
    let mut app = TuiApp::new(snap.clone(), Some(diff.clone()));
    let main_tui = render_tui_text(&mut app, 132, 36);
    app.handle_key(key(KeyCode::Enter));
    let details_tui = render_tui_text(&mut app, 132, 36);
    app.handle_key(key(KeyCode::Esc));
    app.handle_key(key(KeyCode::Char('w')));
    let warn_tui = render_tui_text(&mut app, 132, 36);

    for tui_out in [main_tui, details_tui, warn_tui] {
        assert!(!tui_out.contains('\x1b'), "raw ESC leaked in TUI");
        assert!(!tui_out.contains('\0'), "NUL leaked in TUI");
        assert!(!tui_out.contains('\x07'), "BEL leaked in TUI");
        assert!(!tui_out.contains('\x7F'), "DEL leaked in TUI");
        assert!(!tui_out.contains('\u{202E}'), "BiDi RLO leaked in TUI");
        assert!(!tui_out.contains('\u{2066}'), "BiDi LRI leaked in TUI");
        assert!(!tui_out.contains('\u{061C}'), "BiDi ALM leaked in TUI");
        assert!(
            !tui_out.contains("cHduZWQ="),
            "OSC 52 payload leaked in TUI"
        );
        assert!(
            !tui_out.contains("HIJACKED_TITLE"),
            "OSC 0 title leaked in TUI"
        );
    }

    // 4. HTML Reports (snapshot + diff): strict zero-JS CSP, zero raw XSS, zero BiDi/ANSI/C0/C1.
    for html_doc in [
        render_snapshot_html(&snap, Some(&diff)),
        render_diff_html(&diff),
    ] {
        assert!(html_doc.contains(REPORT_CSP), "missing strict zero-JS CSP");
        assert!(
            !html_doc.contains("script-src"),
            "script-src must not be allowed"
        );
        assert!(
            !html_doc.contains("<script"),
            "inline or injected <script> found"
        );
        assert!(
            !html_doc.contains("<svg/onload"),
            "injected <svg/onload> found"
        );
        for tag in html_doc.split('<').skip(1) {
            let head = tag.split('>').next().unwrap_or("");
            let lower = head.to_ascii_lowercase();
            assert!(!lower.starts_with("script"), "script tag found: <{head}>");
            assert!(
                !lower.contains("onload=")
                    && !lower.contains("onerror=")
                    && !lower.contains("onclick=")
                    && !lower.contains("onmouseover="),
                "inline event handler found on HTML tag: <{head}>"
            );
            assert!(
                !lower.contains("javascript:")
                    && !lower.contains("http://")
                    && !lower.contains("https://"),
                "external or script URI found on HTML tag: <{head}>"
            );
        }
        assert!(!html_doc.contains('\x1b'), "raw ESC leaked in HTML");
        assert!(!html_doc.contains('\0'), "NUL leaked in HTML");
        assert!(!html_doc.contains('\x07'), "BEL leaked in HTML");
        assert!(!html_doc.contains('\x7F'), "DEL leaked in HTML");
        assert!(!html_doc.contains('\u{202E}'), "BiDi RLO leaked in HTML");
        assert!(!html_doc.contains('\u{2066}'), "BiDi LRI leaked in HTML");
        assert!(!html_doc.contains('\u{061C}'), "BiDi ALM leaked in HTML");
        assert!(
            !html_doc.contains("cHduZWQ="),
            "OSC 52 payload leaked in HTML"
        );
        assert!(
            !html_doc.contains("HIJACKED_TITLE"),
            "OSC 0 title leaked in HTML"
        );
        assert!(
            html_doc.contains("&lt;/style&gt;&lt;/title&gt;&lt;script&gt;"),
            "XSS payload must be HTML-escaped"
        );
    }
}

#[test]
fn utf8_torture_arabic_emoji_zwj_nul_empty_and_huge_strings_never_panic() {
    let huge = "أ🛡️👨‍👩‍👧‍👦".repeat(4_000);
    let cases = [
        "",
        " ",
        "\0\0\0",
        "أداة فحص نقاط الثبات والاستمرارية في نظام ويندوز",
        "🔒🛡️🔥🚀✨",
        "👨‍👩‍👧‍👦 👩‍💻 🏳️‍🌈 e\u{0301}",
        "C:\\Users\\أحمد/AppData\\Local\\🛡️\\app\0.exe",
        huge.as_str(),
    ];

    let mut entries = Vec::new();
    for (idx, sample) in cases.iter().enumerate() {
        let clean = sanitize_display(sample);
        assert!(!has_unsafe_display_chars(&clean));
        for max in [0, 1, 2, 5, 16, 64] {
            let truncated = sanitize_and_truncate(sample, max);
            assert!(truncated.chars().count() <= max);
        }
        let _ = redact_text(sample);

        let mut e = PersistenceEntry::new(
            Category::all()[idx % Category::all().len()],
            *sample,
            *sample,
        );
        e.command = Some((*sample).to_string());
        e.target_path = Some((*sample).to_string());
        e.evidence = Some(FileEvidence {
            path: (*sample).to_string(),
            exists: true,
            size_bytes: Some(0),
            sha256: Some((*sample).to_string()),
            created_at: None,
            modified_at: None,
            age_days: Some(i64::try_from(idx).unwrap_or(0)),
            signature: SignatureInfo {
                status: SignatureStatus::Unsigned,
                publisher: Some((*sample).to_string()),
                issuer: Some((*sample).to_string()),
                is_microsoft: false,
                catalog_path: Some((*sample).to_string()),
                error_detail: Some((*sample).to_string()),
            },
        });
        e.risk_hints.push(RiskHint::new(
            "TORTURE",
            RiskLevel::Medium,
            *sample,
            *sample,
            Some(*sample),
        ));
        e.metadata.insert(format!("k{idx}"), (*sample).to_string());
        entries.push(e);
    }

    let snap = ScanSnapshot::new(
        Utc::now(),
        "حاسوب-🔒",
        "windows-👩‍💻",
        "أحمد\0",
        "torture",
        Category::all().to_vec(),
        entries,
        vec![CollectorWarning {
            category: Category::StartupFolders,
            location: huge.clone(),
            message: "تحذير 🔒 \0".to_string(),
        }],
    );

    let empty = ScanSnapshot::new(Utc::now(), "", "", "", "", vec![], vec![], vec![]);
    let diff = diff_snapshots(&empty, &snap, true);

    // CLI tables (plain & styled)
    let _ = render_snapshot_table(&snap);
    let _ = render_snapshot_table_styled(&snap, true);
    let _ = render_diff_table(&diff);
    let _ = render_diff_table_styled(&diff, true);

    // HTML reports
    let html_snap = render_snapshot_html(&snap, Some(&diff));
    let html_diff = render_diff_html(&diff);
    assert!(html_snap.contains("<!DOCTYPE html>"));
    assert!(html_diff.contains("<!DOCTYPE html>"));

    // TUI across narrow 60x18 and wide 132x36
    let mut app = TuiApp::new(snap, Some(diff));
    for (w, h) in [(60, 18), (80, 24), (132, 36)] {
        let _ = render_tui_text(&mut app, w, h);
        app.show_details = true;
        let _ = render_tui_text(&mut app, w, h);
        app.show_details = false;
        app.show_warnings = true;
        let _ = render_tui_text(&mut app, w, h);
        app.show_warnings = false;
    }
}

#[test]
fn tui_all_controls_and_small_terminal_resize_audit() {
    let cfg = CollectorConfig::default();
    let base = generate_demo_baseline(&cfg);
    let curr = generate_demo_current(&cfg);
    let diff = diff_snapshots(&base, &curr, false);

    let mut app = TuiApp::new(curr, Some(diff));
    let total = app.visible_count();
    assert!(total >= 12);

    // Render at 60x18 and confirm entries table renders visible rows without panic.
    let small = render_tui_text(&mut app, 60, 18);
    assert!(small.contains("PersistWatch"));
    assert!(small.contains("Entries"));
    assert!(small.contains("Enter:Inspect"));

    // Navigation: Down/Up/j/k/G/g/Home/End
    app.handle_key(key(KeyCode::Down));
    assert_eq!(app.table_state.selected(), Some(1));
    app.handle_key(key(KeyCode::Char('j')));
    assert_eq!(app.table_state.selected(), Some(2));
    app.handle_key(key(KeyCode::Up));
    assert_eq!(app.table_state.selected(), Some(1));
    app.handle_key(key(KeyCode::Char('k')));
    assert_eq!(app.table_state.selected(), Some(0));
    app.handle_key(key(KeyCode::Char('G')));
    assert_eq!(app.table_state.selected(), Some(total - 1));
    app.handle_key(key(KeyCode::Char('g')));
    assert_eq!(app.table_state.selected(), Some(0));

    // Category tabs: Tab, BackTab, Left, Right, h, l, 1..=8
    app.handle_key(key(KeyCode::Tab));
    assert_eq!(app.selected_tab, 1);
    app.handle_key(key(KeyCode::BackTab));
    assert_eq!(app.selected_tab, 0);
    app.handle_key(key(KeyCode::Right));
    assert_eq!(app.selected_tab, 1);
    app.handle_key(key(KeyCode::Left));
    assert_eq!(app.selected_tab, 0);
    app.handle_key(key(KeyCode::Char('8')));
    assert_eq!(app.active_category(), Some(Category::BrowserExtensions));
    let _ = render_tui_text(&mut app, 60, 18); // Active tab 8 stays visible in narrow window!
    let narrow_tab8 = render_tui_text(&mut app, 60, 18);
    assert!(narrow_tab8.contains("BrowserExt"));
    app.handle_key(key(KeyCode::Char('1')));
    assert_eq!(app.selected_tab, 0);

    // Risk cycle r: Clean -> Low -> Medium -> High -> Critical -> Clean
    for expected in [
        RiskLevel::Low,
        RiskLevel::Medium,
        RiskLevel::High,
        RiskLevel::Critical,
        RiskLevel::Clean,
    ] {
        app.handle_key(key(KeyCode::Char('r')));
        assert_eq!(app.min_risk, expected);
    }

    // Unsigned toggle u & diff toggle d
    app.handle_key(key(KeyCode::Char('u')));
    assert!(app.only_unsigned);
    app.handle_key(key(KeyCode::Char('d')));
    assert!(app.only_diff_changes);

    // Sort cycle s through all 5 modes
    for expected in [
        SortMode::CategoryAsc,
        SortMode::NameAsc,
        SortMode::AgeAsc,
        SortMode::Signature,
        SortMode::RiskDesc,
    ] {
        app.handle_key(key(KeyCode::Char('s')));
        assert_eq!(app.sort_mode, expected);
    }

    // Search /, Backspace, Ctrl+U, typing, Enter
    app.handle_key(key(KeyCode::Char('/')));
    assert!(app.search_active);
    for c in "corp".chars() {
        app.handle_key(key(KeyCode::Char(c)));
    }
    app.handle_key(key(KeyCode::Backspace));
    assert_eq!(app.search_query, "cor");
    app.handle_key(ctrl('u'));
    assert_eq!(app.search_query, "");
    for c in "sethc".chars() {
        app.handle_key(key(KeyCode::Char(c)));
    }
    app.handle_key(key(KeyCode::Enter));
    assert!(!app.search_active);

    // Esc resets all active filters cleanly without quitting
    app.handle_key(key(KeyCode::Esc));
    assert!(!app.has_active_filters());
    assert!(!app.should_quit);
    assert_eq!(app.visible_count(), total);

    // Expanded details view Enter, scroll, next/prev, Esc
    let _ = render_tui_text(&mut app, 60, 18);
    app.handle_key(key(KeyCode::Enter));
    assert!(app.show_details);
    let det_60 = render_tui_text(&mut app, 60, 18);
    assert!(det_60.contains("Forensic Inspector"));
    app.handle_key(key(KeyCode::Char('n')));
    assert_eq!(app.table_state.selected(), Some(1));
    app.handle_key(key(KeyCode::Esc));
    assert!(!app.show_details);

    // Help overlay ? + scroll + Esc
    app.handle_key(key(KeyCode::Char('?')));
    assert!(app.show_help);
    let help_60 = render_tui_text(&mut app, 60, 18);
    assert!(help_60.contains("Keyboard Shortcuts"));
    app.handle_key(key(KeyCode::Down));
    app.handle_key(key(KeyCode::Esc));
    assert!(!app.show_help);

    // Ctrl+C exits even while search is active
    app.handle_key(key(KeyCode::Char('/')));
    app.handle_key(ctrl('c'));
    assert!(app.should_quit);
}
