//! Terminal lifecycle and event loop for `PersistWatch`'s interactive ratatui TUI.

pub mod app;
pub mod ui;

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Once;
use std::time::Duration;

use anyhow::Result;
use crossterm::event::{self, Event, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

use crate::model::ScanSnapshot;
use crate::snapshot::DiffReport;
use crate::tui::app::TuiApp;

static PANIC_HOOK_INSTALLED: Once = Once::new();
static TUI_RAW_MODE_ACTIVE: AtomicBool = AtomicBool::new(false);
static TUI_ALT_SCREEN_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Restores terminal state (raw mode, alternate screen, cursor visibility)
/// idempotently. Safe to invoke from both [`Drop`] and the panic hook.
fn restore_terminal() {
    let was_raw = TUI_RAW_MODE_ACTIVE.swap(false, Ordering::SeqCst);
    let was_alt = TUI_ALT_SCREEN_ACTIVE.swap(false, Ordering::SeqCst);

    if was_raw {
        let _ = disable_raw_mode();
    }
    if was_alt {
        let _ = execute!(io::stdout(), LeaveAlternateScreen, crossterm::cursor::Show);
    } else if was_raw {
        let _ = execute!(io::stdout(), crossterm::cursor::Show);
    }
}

/// Wraps the existing panic hook once so any panic while the TUI owns the
/// terminal restores raw mode and exits the alternate screen before printing
/// the panic report.
fn install_panic_hook_once() {
    PANIC_HOOK_INSTALLED.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore_terminal();
            previous(info);
        }));
    });
}

struct TerminalCleanup;

impl Drop for TerminalCleanup {
    fn drop(&mut self) {
        restore_terminal();
    }
}

/// Launches the interactive read-only `PersistWatch` TUI until the user exits.
pub fn run_tui(snapshot: ScanSnapshot, diff: Option<DiffReport>) -> Result<()> {
    install_panic_hook_once();

    enable_raw_mode()?;
    TUI_RAW_MODE_ACTIVE.store(true, Ordering::SeqCst);
    let _cleanup = TerminalCleanup;

    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, crossterm::cursor::Hide)?;
    TUI_ALT_SCREEN_ACTIVE.store(true, Ordering::SeqCst);

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;
    let mut app = TuiApp::new(snapshot, diff);

    while !app.should_quit {
        terminal.draw(|frame| ui::render(frame, &mut app))?;
        if event::poll(Duration::from_millis(200))? {
            if let Event::Key(key) = event::read()? {
                if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) {
                    app.handle_key(key);
                }
            }
        }
    }

    terminal.show_cursor()?;
    Ok(())
}
