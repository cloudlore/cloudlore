//! The question about the login that `cloudlore sync` asks, and what it prints for the next time.

use std::error::Error;
use std::fmt::Write as _;
use std::path::Path;

use cloudlore_aws::{DEFAULT, Profile, quote};
use dialoguer::Select;

use crate::Options;
use crate::regions;

#[derive(Debug, PartialEq, Eq)]
pub enum Choice {
    Profile(String),
    /// The login that no profile names.
    Other,
}

impl Choice {
    pub fn profile(&self) -> Option<&str> {
        match self {
            Self::Profile(name) => Some(name),
            Self::Other => None,
        }
    }
}

/// Lets the user pick one of the profiles, or the login from `other`, in a list on the terminal.
/// Returns nothing if the user stops.
pub fn select(profiles: &[Profile], other: Option<&str>) -> Result<Option<Choice>, Box<dyn Error>> {
    let question = Select::new()
        .with_prompt("Which AWS profile? Arrow keys to move, Enter to start, Esc to stop")
        .items(lines(profiles, other))
        .default(first_marked(profiles))
        .report(false);
    let picked = regions::ask(|| question.interact_opt())?;
    Ok(picked.map(|position| match profiles.get(position) {
        Some(profile) => Choice::Profile(profile.name.clone()),
        None => Choice::Other,
    }))
}

/// One line for each login. The one from `other` is the last.
fn lines(profiles: &[Profile], other: Option<&str>) -> Vec<String> {
    let suggested = suggested(profiles);
    let line = |(index, profile)| line(profile, suggested == Some(index));
    let other = other.map(|other| format!("no profile, but {other}"));
    profiles.iter().enumerate().map(line).chain(other).collect()
}

/// Where the list starts: at the suggested profile, or else the one that the AWS CLI would use.
fn first_marked(profiles: &[Profile]) -> usize {
    let default = || profiles.iter().position(|one| one.name == DEFAULT);
    suggested(profiles).or_else(default).unwrap_or(0)
}

fn suggested(profiles: &[Profile]) -> Option<usize> {
    profiles.iter().position(sounds_read_only)
}

fn line(profile: &Profile, is_suggested: bool) -> String {
    let note = if is_suggested {
        "  <- sounds read-only, but only the name was checked"
    } else {
        ""
    };
    format!("{}{note}", describe(profile))
}

fn describe(profile: &Profile) -> String {
    let account = profile.account.as_deref().map(|id| format!("account {id}"));
    let details: Vec<&str> = [account.as_deref(), profile.region.as_deref()]
        .into_iter()
        .flatten()
        .collect();
    if details.is_empty() {
        profile.name.clone()
    } else {
        format!("{} ({})", profile.name, details.join(", "))
    }
}

/// Only a guess from the name. It does not check what the profile can do.
fn sounds_read_only(profile: &Profile) -> bool {
    let name: String = profile
        .name
        .to_lowercase()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect();
    let has = |hints: &[&str]| hints.iter().any(|hint| name.contains(hint));
    // Suggesting none is better than suggesting the wrong one.
    has(&["readonly", "viewonly", "viewer", "audit"])
        && !has(&[
            "admin", "write", "power", "full", "root", "owner", "edit", "deploy", "manage",
            "super", "non", "not",
        ])
}

/// The command that repeats this sync without the question.
pub fn sync_command(choice: &Choice, regions: &[String], options: &Options) -> String {
    let mut command = "cloudlore sync".to_owned();
    if let Choice::Profile(name) = choice {
        let _ = write!(command, " --profile {}", quote(name));
    }
    for (option, values) in [("region", regions), ("only", &options.only)] {
        if !values.is_empty() {
            let values: Vec<String> = values.iter().map(|value| quote(value)).collect();
            let _ = write!(command, " --{option} {}", values.join(","));
        }
    }
    let _ = write!(
        command,
        " --out {}",
        quote(&options.out.display().to_string())
    );
    if options.strict {
        command += " --strict";
    }
    command
}

/// How to teach an agent the commands that read this copy.
pub fn skill_command(out: &Path) -> String {
    let out = quote(&out.display().to_string());
    format!("cloudlore skill --into <skills folder, such as ~/.claude/skills> --from {out}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(name: &str, region: Option<&str>) -> Profile {
        Profile::new(name, None, region)
    }

    #[test]
    fn the_list_starts_at_the_suggested_profile_or_the_default() {
        let dev = profile("dev", Some("eu-west-1"));
        let default = profile("default", None);
        let read = profile("read-only", None);
        let all = [dev.clone(), default.clone(), read];
        let expected = [
            "dev (eu-west-1)",
            "default",
            "read-only  <- sounds read-only, but only the name was checked",
            "no profile, but the keys in X",
        ];
        assert_eq!(lines(&all, Some("the keys in X")), expected);
        assert_eq!(first_marked(&all), 2);
        assert_eq!(first_marked(&[dev.clone(), default]), 1);
        assert_eq!(first_marked(&[dev]), 0);
    }

    #[test]
    fn a_name_that_also_says_something_else_is_not_suggested() {
        for name in [
            "admin-audit",
            "ReadOnly-and-Write",
            "not-readonly",
            "poweruser_viewer",
        ] {
            assert_eq!(
                suggested(&[profile("dev", None), profile(name, None)]),
                None
            );
        }
        let read = [profile("dev", None), profile("Read-Only", None)];
        assert_eq!(suggested(&read), Some(1));
    }

    #[test]
    fn the_printed_command_is_safe_to_paste() {
        let choice = Choice::Profile("a b; rm 'x'".to_owned());
        let mut options = Options {
            out: "cloudlore".into(),
            only: Vec::new(),
            strict: false,
            verbose: false,
            test_allowlist: None,
        };
        assert_eq!(
            sync_command(&choice, &[], &options),
            r"cloudlore sync --profile 'a b; rm '\''x'\''' --out cloudlore"
        );
        options.strict = true;
        options.only = vec!["sqs".to_owned(), "$(x)".to_owned()];
        let regions = ["eu-west-1", "us-east-1"].map(str::to_owned);
        assert_eq!(
            sync_command(&Choice::Other, &regions, &options),
            "cloudlore sync --region eu-west-1,us-east-1 --only sqs,'$(x)' --out cloudlore --strict"
        );
    }
}
