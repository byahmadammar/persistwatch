//! Terminal lifecycle and event loop for `PersistWatch`'s interactive ratatui TUI.

pub mod app;
pub mod ui;

use std::io;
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

struct TerminalCleanup {
    alt_screen_entered: bool,
}

impl Drop for TerminalCleanup {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        if self.alt_screen_entered {
            let _ = execute!(io::stdout(), LeaveAlternateScreen, crossterm::cursor::Show);
        } else {
            let _ = execute!(io::stdout(), crossterm::cursor::Show);
        }
    }
}

/// Launches the interactive read-only `PersistWatch` TUI until the user exits.
pub fn run_tui(snapshot: ScanSnapshot, diff: Option<DiffReport>) -> Result<()> {
    enable_raw_mode()?;
    let mut cleanup = TerminalCleanup {
        alt_screen_entered: false,
    };
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    cleanup.alt_screen_entered = true;

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    let mut app = TuiApp::new(snapshot, diff);

    while !app.should_quit {
        terminal.draw(|frame| ui::render(frame, &mut app))?;
        if event::poll(Duration::from_millis(200))? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    app.handle_key(key);
                }
            }
        }
    }

    terminal.show_cursor()?;
    Ok(())
}
