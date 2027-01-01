//! Developer tool that turns AWS's API models into a proposed call plan. Not shipped to users.
//! It works offline: it reads files and prints text.

mod answer;
mod chain;
mod check;
mod model;
mod names;
mod policy;
mod report;

use std::fmt::Display;
use std::io::{self, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(about = "Propose and check call plans, using AWS's API models. Works offline.")]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print the proposed plan as Markdown
    Report {
        /// Folder with the model files
        #[arg(long)]
        models: PathBuf,
        /// Only this service, such as `iam`
        #[arg(long)]
        service: Option<String>,
    },
    /// Check the rule files against the models
    Check {
        /// Folder with the model files
        #[arg(long)]
        models: PathBuf,
        /// The `rules` folder
        #[arg(long)]
        rules: PathBuf,
    },
}

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("cannot read {path}: {source}")]
    Read { path: PathBuf, source: io::Error },
    #[error("cannot parse the model {path}: {source}")]
    Json {
        path: PathBuf,
        source: serde_json::Error,
    },
    #[error("the model of {0} has no service in it")]
    NoService(String),
    #[error("the model of {service} refers to a shape it does not define: {shape}")]
    MissingShape { service: String, shape: String },
    #[error("cannot use the files in policy: {0}")]
    Policy(String),
    #[error("nothing to do: no {0} found")]
    Nothing(String),
}

fn main() -> ExitCode {
    let result = match Args::parse().command {
        Command::Report { models, service } => run_report(&models, service.as_deref()),
        Command::Check { models, rules } => run_check(&models, &rules),
    };
    result.unwrap_or_else(|error| {
        let _ = writeln!(io::stderr(), "error: {error}");
        ExitCode::FAILURE
    })
}

/// Unlike `println!`, this does not stop the program if nobody reads the output any more.
fn say(line: impl Display) {
    let _ = writeln!(io::stdout(), "{line}");
}

fn run_report(models: &std::path::Path, only: Option<&str>) -> Result<ExitCode, Error> {
    let policy = policy::Policy::built_in()?;
    let mut plans = Vec::new();
    for model in model::load_all(models, only)? {
        plans.push(chain::plan(&model, &policy)?);
    }
    say(report::render(&plans).trim_end());
    Ok(ExitCode::SUCCESS)
}

fn run_check(models: &std::path::Path, rules: &std::path::Path) -> Result<ExitCode, Error> {
    let outcome = check::run(models, rules)?;
    for warning in &outcome.warnings {
        say(format!("warning: {warning}"));
    }
    if !outcome.skipped.is_empty() {
        say(format!(
            "Not checked, because there is no model: {}",
            outcome.skipped.join(", ")
        ));
    }
    for problem in &outcome.problems {
        say(problem);
    }
    if outcome.problems.is_empty() {
        say(format!(
            "Rule files match the models: {}. {} warnings",
            outcome.checked.join(", "),
            outcome.warnings.len()
        ));
        return Ok(ExitCode::SUCCESS);
    }
    say(format!(
        "{} problems and {} warnings found",
        outcome.problems.len(),
        outcome.warnings.len()
    ));
    Ok(ExitCode::FAILURE)
}
