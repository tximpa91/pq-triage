use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};
use pq_triage::model::Action;
use pq_triage::{live, repo, report};
use serde_json::json;

/// What to change for post-quantum cryptography, and what to leave alone.
///
/// Every result lands in one of three groups. change_now: key exchange and encryption,
/// because data recorded today can be opened later. plan: signatures and logins.
/// leave_alone: symmetric encryption, hashes, passwords and post-quantum algorithms.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Read a folder or a file. Nothing in it is run.
    Scan {
        path: PathBuf,
        #[command(flatten)]
        output: Output,
    },
    /// Check TLS on hosts you own or may test. Only handshakes are sent.
    Live {
        #[arg(required = true)]
        host: Vec<String>,
        /// Seconds to wait for each connection
        #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u64).range(1..=120))]
        timeout: u64,
        #[command(flatten)]
        output: Output,
    },
}

#[derive(Args)]
struct Output {
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Exit with 1 when something is in this group or a more urgent one
    #[arg(long, value_enum)]
    fail_on: Option<Action>,
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
enum Format {
    Text,
    Json,
}

fn main() -> ExitCode {
    let (output, actions, text, json, failed) = match Cli::parse().command {
        Command::Scan { path, output } => {
            if !path.exists() {
                eprintln!("error: no such path: {}", path.display());
                return ExitCode::from(2);
            }
            let found = repo::scan(&path);
            let actions: Vec<Action> = found.findings.iter().map(|f| f.action).collect();
            (output, actions, report::scan(&found), json!(found), false)
        }
        Command::Live { host, timeout, output } => {
            let hosts: Vec<_> = host.iter().map(|h| live::check(h, Duration::from_secs(timeout))).collect();
            let actions = hosts.iter().flat_map(|h| &h.findings).map(|f| f.action).collect();
            let failed = hosts.iter().any(|h| h.error.is_some());
            let json = json!({"tool": env!("CARGO_PKG_NAME"), "version": env!("CARGO_PKG_VERSION"), "hosts": hosts});
            (output, actions, report::live(&hosts), json, failed)
        }
    };
    let text = if output.format == Format::Json { format!("{json:#}\n") } else { text };
    // A closed pipe, as in `pq-triage scan . | head`, is not an error.
    let _ = std::io::stdout().write_all(text.as_bytes());
    if output.fail_on.is_some_and(|limit| actions.iter().any(|a| *a <= limit)) {
        return ExitCode::from(1);
    }
    if failed { ExitCode::from(2) } else { ExitCode::SUCCESS }
}
