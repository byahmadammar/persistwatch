//! `PersistWatch` v1 CLI / TUI entrypoint.

use std::process::ExitCode;

use clap::Parser;
use persistwatch::cli::{execute, Cli};

fn main() -> ExitCode {
    let cli = Cli::parse();
    match execute(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}
