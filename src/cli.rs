//! Command-line interface powered by `clap` derive macros.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};

use crate::collectors::CollectorConfig;
use crate::demo::{generate_demo_baseline, generate_demo_current};
use crate::engine::run_live_scan;
use crate::model::{Category, RiskLevel, ScanSnapshot, ScanSummary, SignatureStatus};
use crate::redact::{redact_diff, redact_snapshot, write_private_file};
use crate::report::html::{
    render_diff_html, render_snapshot_html, write_diff_html, write_snapshot_html,
};
use crate::report::json::{
    render_diff_json, render_snapshot_json, write_diff_json, write_snapshot_json,
};
use crate::report::table::{
    render_diff_table_styled, render_snapshot_table_styled, should_use_color,
};
use crate::report::OutputFormat;
use crate::snapshot::{diff_snapshots, load_diff_report, load_snapshot, save_snapshot, DiffReport};
use crate::tui::run_tui;

/// `PersistWatch` v1 — Read-only Windows persistence & autostart security auditor.
#[derive(Debug, Parser)]
#[command(
    name = "persistwatch",
    version,
    about = "Read-only Windows persistence & autostart security auditor (CLI + TUI)",
    long_about = "PersistWatch v1 audits Windows Run/RunOnce keys, Startup folders, scheduled tasks, auto-start services, Winlogon, IFEO, and browser extensions in strict read-only mode, verifying Authenticode signatures, publisher identity, SHA-256 hashes, file age, and baseline drift."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

/// Top-level CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run a read-only persistence audit and print or export results.
    Scan(ScanArgs),
    /// Capture a baseline JSON snapshot for future drift comparison.
    Snapshot(SnapshotArgs),
    /// Compare a baseline JSON snapshot against another snapshot or a live scan.
    Diff(DiffArgs),
    /// Launch the interactive ratatui terminal dashboard.
    Tui(TuiArgs),
    /// Render an HTML or table report from a saved JSON snapshot or diff file.
    Report(ReportArgs),
}

/// Shared scan source & collector selection flags.
#[derive(Debug, Clone, Args)]
pub struct SourceArgs {
    /// Persistence categories to audit (comma-separated: run-keys,startup,tasks,services,winlogon,ifeo,extensions).
    #[arg(short = 'c', long, value_delimiter = ',')]
    pub collectors: Vec<Category>,

    /// Include disabled tasks, StartupApproved-disabled items, and manual/disabled services.
    #[arg(long)]
    pub include_disabled: bool,

    /// Audit an offline extracted Windows filesystem root instead of live system folders.
    #[arg(long)]
    pub offline_root: Option<PathBuf>,

    /// Run against a realistic synthetic Windows dataset (useful on non-Windows hosts or demos).
    #[arg(long)]
    pub demo: bool,
}

impl SourceArgs {
    pub fn to_collector_config(&self) -> CollectorConfig {
        CollectorConfig {
            categories: if self.collectors.is_empty() {
                Category::all().to_vec()
            } else {
                self.collectors.clone()
            },
            include_disabled: self.include_disabled,
            offline_root: self.offline_root.clone(),
        }
    }
}

/// Arguments for `persistwatch scan`.
#[derive(Debug, Args)]
pub struct ScanArgs {
    #[command(flatten)]
    pub source: SourceArgs,

    /// Primary output format written to stdout (or `--output`).
    #[arg(short = 'f', long, default_value = "table")]
    pub format: OutputFormat,

    /// Write primary formatted output to this path instead of stdout.
    #[arg(short = 'o', long)]
    pub output: Option<PathBuf>,

    /// Also export full structured JSON snapshot (or diff if `--only-changes`) to this path.
    #[arg(long)]
    pub json: Option<PathBuf>,

    /// Also export a standalone offline HTML security report to this path.
    #[arg(long)]
    pub html: Option<PathBuf>,

    /// Compare scan results against an existing baseline JSON snapshot.
    #[arg(short = 'b', long)]
    pub baseline: Option<PathBuf>,

    /// In `--demo` mode, automatically diff against the synthetic clean baseline.
    #[arg(long)]
    pub baseline_demo: bool,

    /// Minimum risk level to display (clean, low, medium, high, critical).
    #[arg(long, default_value = "clean")]
    pub min_risk: RiskLevel,

    /// Only show entries with unsigned, invalid, untrusted, expired, revoked, or missing targets.
    #[arg(long)]
    pub only_unsigned: bool,

    /// When comparing against a baseline, print/export only the diff summary & changed items.
    #[arg(long)]
    pub only_changes: bool,

    /// Redact hostnames, OS usernames, user profile paths, principals, and inline secrets in outputs.
    #[arg(long)]
    pub redact: bool,
}

/// Arguments for `persistwatch snapshot`.
#[derive(Debug, Args)]
pub struct SnapshotArgs {
    /// Destination JSON path for the baseline snapshot.
    pub output: PathBuf,

    #[command(flatten)]
    pub source: SourceArgs,

    /// When `--demo` is set, save the clean pre-incident synthetic baseline instead of current state.
    #[arg(long)]
    pub demo_baseline: bool,

    /// Redact hostnames, OS usernames, user profile paths, principals, and inline secrets before saving.
    #[arg(long)]
    pub redact: bool,
}

/// Arguments for `persistwatch diff`.
#[derive(Debug, Args)]
pub struct DiffArgs {
    /// Path to the known-good baseline JSON snapshot.
    pub baseline: PathBuf,

    /// Optional path to a second JSON snapshot (if omitted, performs a live/demo/offline scan).
    pub target: Option<PathBuf>,

    #[command(flatten)]
    pub source: SourceArgs,

    /// Primary output format written to stdout (or `--output`).
    #[arg(short = 'f', long, default_value = "table")]
    pub format: OutputFormat,

    /// Write primary formatted output to this path instead of stdout.
    #[arg(short = 'o', long)]
    pub output: Option<PathBuf>,

    /// Also export the structured diff report JSON to this path.
    #[arg(long)]
    pub json: Option<PathBuf>,

    /// Also export a standalone offline HTML diff report to this path.
    #[arg(long)]
    pub html: Option<PathBuf>,

    /// Include unchanged baseline entries in the diff output.
    #[arg(long)]
    pub include_unchanged: bool,

    /// Redact hostnames, OS usernames, user profile paths, principals, and inline secrets in outputs.
    #[arg(long)]
    pub redact: bool,
}

/// Arguments for `persistwatch tui`.
#[derive(Debug, Args)]
pub struct TuiArgs {
    #[command(flatten)]
    pub source: SourceArgs,

    /// Load an existing snapshot JSON file instead of running a new scan.
    #[arg(short = 'i', long)]
    pub input: Option<PathBuf>,

    /// Load a baseline JSON snapshot to highlight added/changed/removed entries in the TUI.
    #[arg(short = 'b', long)]
    pub baseline: Option<PathBuf>,

    /// In `--demo` mode, automatically overlay diff against the synthetic clean baseline.
    #[arg(long)]
    pub baseline_demo: bool,
}

/// Arguments for `persistwatch report`.
#[derive(Debug, Args)]
pub struct ReportArgs {
    /// Input JSON file (either a `ScanSnapshot` or a `DiffReport`).
    pub input: PathBuf,

    /// Optional baseline JSON snapshot to attach a diff section when rendering a snapshot.
    #[arg(short = 'b', long)]
    pub baseline: Option<PathBuf>,

    /// Write standalone HTML report to this path.
    #[arg(long)]
    pub html: Option<PathBuf>,

    /// Primary output format written to stdout (or `--output`).
    #[arg(short = 'f', long, default_value = "table")]
    pub format: OutputFormat,

    /// Write primary formatted output to this path instead of stdout.
    #[arg(short = 'o', long)]
    pub output: Option<PathBuf>,

    /// Redact hostnames, OS usernames, user profile paths, principals, and inline secrets in outputs.
    #[arg(long)]
    pub redact: bool,
}

/// Executes a parsed `Cli` command end-to-end.
pub fn execute(cli: &Cli) -> Result<()> {
    match &cli.command {
        Commands::Scan(args) => handle_scan(args),
        Commands::Snapshot(args) => handle_snapshot(args),
        Commands::Diff(args) => handle_diff(args),
        Commands::Tui(args) => handle_tui(args),
        Commands::Report(args) => handle_report(args),
    }
}

fn acquire_snapshot(source: &SourceArgs, demo_baseline: bool) -> ScanSnapshot {
    let cfg = source.to_collector_config();
    if source.demo {
        if demo_baseline {
            generate_demo_baseline(&cfg)
        } else {
            generate_demo_current(&cfg)
        }
    } else {
        run_live_scan(&cfg)
    }
}

fn filter_snapshot(
    mut snapshot: ScanSnapshot,
    min_risk: RiskLevel,
    only_unsigned: bool,
) -> ScanSnapshot {
    if min_risk == RiskLevel::Clean && !only_unsigned {
        return snapshot;
    }

    snapshot.entries.retain(|e| {
        if e.risk_level < min_risk {
            return false;
        }
        if only_unsigned {
            let concerning = e
                .signature_status()
                .is_some_and(SignatureStatus::is_concerning);
            if !concerning {
                return false;
            }
        }
        true
    });
    snapshot.summary = ScanSummary::compute(&snapshot.entries, &snapshot.warnings);
    snapshot
}

fn handle_scan(args: &ScanArgs) -> Result<()> {
    let raw_snapshot = acquire_snapshot(&args.source, false);

    let mut diff_report: Option<DiffReport> = if let Some(base_path) = &args.baseline {
        let baseline = load_snapshot(base_path)
            .with_context(|| format!("Failed to load baseline '{}'", base_path.display()))?;
        Some(diff_snapshots(&baseline, &raw_snapshot, false))
    } else if args.source.demo && args.baseline_demo {
        let baseline = generate_demo_baseline(&args.source.to_collector_config());
        Some(diff_snapshots(&baseline, &raw_snapshot, false))
    } else {
        None
    };

    let mut display_snapshot = filter_snapshot(raw_snapshot, args.min_risk, args.only_unsigned);
    if args.redact {
        display_snapshot = redact_snapshot(&display_snapshot);
        diff_report = diff_report.map(|d| redact_diff(&d));
    }

    if let Some(json_path) = &args.json {
        if args.only_changes {
            if let Some(ref d) = diff_report {
                write_diff_json(json_path, d)?;
            } else {
                write_snapshot_json(json_path, &display_snapshot)?;
            }
        } else {
            write_snapshot_json(json_path, &display_snapshot)?;
        }
    }

    if let Some(html_path) = &args.html {
        if args.only_changes {
            if let Some(ref d) = diff_report {
                write_diff_html(html_path, d)?;
            } else {
                write_snapshot_html(html_path, &display_snapshot, None)?;
            }
        } else {
            write_snapshot_html(html_path, &display_snapshot, diff_report.as_ref())?;
        }
    }

    let use_color = args.output.is_none() && should_use_color();
    let rendered = if args.only_changes {
        if let Some(ref d) = diff_report {
            render_diff_by_format(d, args.format, use_color)?
        } else {
            render_snapshot_by_format(&display_snapshot, None, args.format, use_color)?
        }
    } else {
        render_snapshot_by_format(
            &display_snapshot,
            diff_report.as_ref(),
            args.format,
            use_color,
        )?
    };

    emit_output(&rendered, args.output.as_deref())
}

fn handle_snapshot(args: &SnapshotArgs) -> Result<()> {
    let mut snap = acquire_snapshot(&args.source, args.demo_baseline);
    if args.redact {
        snap = redact_snapshot(&snap);
    }
    save_snapshot(&args.output, &snap)?;
    println!(
        "Saved read-only baseline snapshot ({} entries, {} warnings) to {}",
        snap.summary.total_entries,
        snap.summary.warning_count,
        args.output.display()
    );
    Ok(())
}

fn handle_diff(args: &DiffArgs) -> Result<()> {
    let baseline = load_snapshot(&args.baseline)
        .with_context(|| format!("Failed to load baseline '{}'", args.baseline.display()))?;

    let current = if let Some(target_path) = &args.target {
        load_snapshot(target_path).with_context(|| {
            format!("Failed to load target snapshot '{}'", target_path.display())
        })?
    } else {
        acquire_snapshot(&args.source, false)
    };

    let mut diff = diff_snapshots(&baseline, &current, args.include_unchanged);
    if args.redact {
        diff = redact_diff(&diff);
    }

    if let Some(json_path) = &args.json {
        write_diff_json(json_path, &diff)?;
    }
    if let Some(html_path) = &args.html {
        write_diff_html(html_path, &diff)?;
    }

    let use_color = args.output.is_none() && should_use_color();
    let rendered = render_diff_by_format(&diff, args.format, use_color)?;
    emit_output(&rendered, args.output.as_deref())
}

fn handle_tui(args: &TuiArgs) -> Result<()> {
    let snapshot = if let Some(input_path) = &args.input {
        load_snapshot(input_path)
            .with_context(|| format!("Failed to load snapshot '{}'", input_path.display()))?
    } else {
        acquire_snapshot(&args.source, false)
    };

    let diff = if let Some(base_path) = &args.baseline {
        let base = load_snapshot(base_path)
            .with_context(|| format!("Failed to load baseline '{}'", base_path.display()))?;
        Some(diff_snapshots(&base, &snapshot, false))
    } else if args.source.demo && args.baseline_demo {
        let base = generate_demo_baseline(&args.source.to_collector_config());
        Some(diff_snapshots(&base, &snapshot, false))
    } else {
        None
    };

    run_tui(snapshot, diff)
}

fn handle_report(args: &ReportArgs) -> Result<()> {
    use crate::error::PersistWatchError;

    // Support both ScanSnapshot and DiffReport JSON files seamlessly, while preserving
    // explicit schema-version and filesystem I/O errors instead of masking them.
    match load_snapshot(&args.input) {
        Ok(mut snapshot) => {
            let mut diff = if let Some(base_path) = &args.baseline {
                let base = load_snapshot(base_path)?;
                Some(diff_snapshots(&base, &snapshot, false))
            } else {
                None
            };
            if args.redact {
                snapshot = redact_snapshot(&snapshot);
                diff = diff.map(|d| redact_diff(&d));
            }

            if let Some(html_path) = &args.html {
                write_snapshot_html(html_path, &snapshot, diff.as_ref())?;
                println!("Wrote HTML report to {}", html_path.display());
                if args.output.is_none() && args.format == OutputFormat::Table {
                    return Ok(());
                }
            }

            let use_color = args.output.is_none() && should_use_color();
            let rendered =
                render_snapshot_by_format(&snapshot, diff.as_ref(), args.format, use_color)?;
            emit_output(&rendered, args.output.as_deref())
        }
        Err(
            err @ (PersistWatchError::UnsupportedSchemaVersion { .. }
            | PersistWatchError::Io { .. }),
        ) => Err(err.into()),
        Err(_) => {
            let mut diff = match load_diff_report(&args.input) {
                Ok(d) => d,
                Err(
                    err @ (PersistWatchError::UnsupportedSchemaVersion { .. }
                    | PersistWatchError::Io { .. }),
                ) => return Err(err.into()),
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!(
                            "Input '{}' is neither a valid PersistWatch snapshot nor diff JSON",
                            args.input.display()
                        )
                    });
                }
            };
            if args.redact {
                diff = redact_diff(&diff);
            }

            if let Some(html_path) = &args.html {
                write_diff_html(html_path, &diff)?;
                println!("Wrote HTML diff report to {}", html_path.display());
                if args.output.is_none() && args.format == OutputFormat::Table {
                    return Ok(());
                }
            }

            let use_color = args.output.is_none() && should_use_color();
            let rendered = render_diff_by_format(&diff, args.format, use_color)?;
            emit_output(&rendered, args.output.as_deref())
        }
    }
}

fn render_snapshot_by_format(
    snapshot: &ScanSnapshot,
    diff: Option<&DiffReport>,
    format: OutputFormat,
    use_color: bool,
) -> Result<String> {
    match format {
        OutputFormat::Table => {
            let mut out = render_snapshot_table_styled(snapshot, use_color);
            if let Some(d) = diff {
                out.push('\n');
                out.push_str(&render_diff_table_styled(d, use_color));
            }
            Ok(out)
        }
        OutputFormat::Json => Ok(render_snapshot_json(snapshot)?),
        OutputFormat::Html => Ok(render_snapshot_html(snapshot, diff)),
    }
}

fn render_diff_by_format(
    diff: &DiffReport,
    format: OutputFormat,
    use_color: bool,
) -> Result<String> {
    match format {
        OutputFormat::Table => Ok(render_diff_table_styled(diff, use_color)),
        OutputFormat::Json => Ok(render_diff_json(diff)?),
        OutputFormat::Html => Ok(render_diff_html(diff)),
    }
}

fn emit_output(content: &str, output_path: Option<&Path>) -> Result<()> {
    if let Some(path) = output_path {
        write_private_file(path, content)
            .with_context(|| format!("Failed to write output file '{}'", path.display()))?;
    } else {
        print!("{content}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cli_scan_snapshot_diff_tui_and_report_commands() {
        let cli = Cli::try_parse_from([
            "persistwatch",
            "scan",
            "--collectors",
            "run-keys,ifeo,extensions",
            "--min-risk",
            "high",
            "--only-unsigned",
            "--format",
            "json",
            "--demo",
        ])
        .unwrap();

        match cli.command {
            Commands::Scan(args) => {
                assert_eq!(
                    args.source.collectors,
                    vec![
                        Category::RunKeys,
                        Category::Ifeo,
                        Category::BrowserExtensions
                    ]
                );
                assert_eq!(args.min_risk, RiskLevel::High);
                assert!(args.only_unsigned);
                assert_eq!(args.format, OutputFormat::Json);
                assert!(args.source.demo);
            }
            _ => panic!("expected Scan subcommand"),
        }

        let diff_cli = Cli::try_parse_from([
            "persistwatch",
            "diff",
            "base.json",
            "curr.json",
            "--html",
            "diff.html",
            "--include-unchanged",
        ])
        .unwrap();
        match diff_cli.command {
            Commands::Diff(d) => {
                assert_eq!(d.baseline, PathBuf::from("base.json"));
                assert_eq!(d.target, Some(PathBuf::from("curr.json")));
                assert_eq!(d.html, Some(PathBuf::from("diff.html")));
                assert!(d.include_unchanged);
            }
            _ => panic!("expected Diff subcommand"),
        }
    }
}
