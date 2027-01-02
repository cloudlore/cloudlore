//! The `cloudlore` command.
//!
//! Only `sync` contacts AWS. The others read a finished copy.

mod login;
mod progress;
mod regions;
mod say;

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::env;
use std::error::Error;
use std::fmt::{self, Write as _};
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::{self, ExitCode};
use std::time::Instant;

use clap::{Args, CommandFactory, Parser, Subcommand};
use clap_complete::{Shell, generate};
use cloudlore_aws::{
    Allowlist, Client, CollectError, DEFAULT, Login, Plan, Profile, Progress, START_REGION, Strict,
    Sync, asked_once, available_services, check_region_name, planned_calls, quote,
    read_only_policies,
};
use cloudlore_core::{
    AskError, Copy, Output, REGIONS_KNOWN, Snapshot, check_output_folder, hash, is_copy, is_home,
    is_inside_copy, skill,
};
use regions::{Found, is_someone_there};
use say::{answer, say, warn};

/// Where a copy is if nobody names another folder.
const DEFAULT_OUT: &str = "cloudlore";

const START: &str = "\
Start with:
  cloudlore sync                  copy the account. It asks for what it needs
  cloudlore used-by role/deploy   what uses this role
  cloudlore diff                  what changed since the last sync

Exit codes: 0 it worked, 1 it did not, 2 wrong arguments. Gaps in a copy are no error, \
`cloudlore coverage` lists them.";

/// Copies the configuration of an AWS account into local files, for AI agents to read.
/// It only sends reviewed read calls.
#[derive(Parser)]
#[command(name = "cloudlore", version, after_help = START)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Copy the account
    Sync {
        /// AWS profile to use. By default, the same one as the AWS CLI, but it asks if there are
        /// several and no variable names one.
        #[arg(long)]
        profile: Option<String>,
        /// AWS regions, separated by commas, such as eu-west-1,us-east-1. By default, those of the
        /// copy that is already there, or else all that are in use.
        #[arg(long, value_delimiter = ',', value_parser = trimmed)]
        region: Vec<String>,
        /// Ask for the profile and the regions again, also if a variable or the copy that is already
        /// there names them
        #[arg(long, conflicts_with = "dry_run")]
        choose: bool,
        /// Print the planned calls and send nothing
        #[arg(long)]
        dry_run: bool,
        #[command(flatten)]
        options: Options,
    },
    /// Settings and links of resources, from the copy
    Show {
        /// A name, ID, ARN or type/name, such as queue/orders
        #[arg(required = true)]
        names: Vec<String>,
        #[command(flatten)]
        from: From,
    },
    /// What uses resources, and whose policies allow access to them
    UsedBy {
        /// A name, ID, ARN or type/name, such as queue/orders
        #[arg(required = true)]
        names: Vec<String>,
        #[command(flatten)]
        from: From,
    },
    /// Find resources by name, type, tag or setting
    Find {
        /// Without it, shows what the copy has
        text: Option<String>,
        #[command(flatten)]
        from: From,
    },
    /// What nothing in the copy uses
    Unused {
        /// A type, such as volume
        kind: Option<String>,
        #[command(flatten)]
        from: From,
    },
    /// What was added, changed or removed since the copy before this one
    Diff {
        #[command(flatten)]
        from: From,
    },
    /// What is missing from the copy, and why
    Coverage {
        #[command(flatten)]
        from: From,
    },
    /// Run one SQL query on the copy. It can only read.
    Sql {
        /// Without it, shows the tables and example queries
        // It can start with a comment, which has the same two dashes as an option.
        #[arg(allow_hyphen_values = true)]
        query: Option<String>,
        #[command(flatten)]
        from: From,
    },
    /// Teach your AI agent these commands. Prints a skill, or saves it.
    Skill {
        /// The skills folder of your agent, such as ~/.claude/skills
        #[arg(long)]
        into: Option<PathBuf>,
        #[command(flatten)]
        from: From,
    },
    /// Print the completions for a shell, such as zsh
    Completions { shell: Shell },
}

#[derive(Args)]
struct From {
    /// Folder of the copy. By default, the one that the current folder is in, or else `cloudlore`.
    #[arg(long)]
    from: Option<PathBuf>,
}

impl From {
    fn folder(&self) -> PathBuf {
        if let Some(folder) = &self.from {
            return folder.clone();
        }
        let here = Path::new(".");
        if is_copy(here) {
            return here.to_owned();
        }
        // An agent that followed a path is somewhere below it.
        let here = env::current_dir().unwrap_or_default();
        let above = here.ancestors().find(|folder| is_copy(folder));
        above.map_or_else(|| PathBuf::from(DEFAULT_OUT), Path::to_owned)
    }

    fn open(&self) -> Result<Copy, AskError> {
        Ok(Copy::open(&self.folder())?.named(self.from.as_deref()))
    }
}

/// People write a space after a comma.
#[expect(clippy::unnecessary_wraps, reason = "clap wants a `Result`")]
fn trimmed(text: &str) -> Result<String, Infallible> {
    Ok(text.trim().to_owned())
}

/// Services have small letters, and people know them as SQS and S3.
#[expect(clippy::unnecessary_wraps, reason = "clap wants a `Result`")]
fn service_name(text: &str) -> Result<String, Infallible> {
    Ok(text.trim().to_lowercase())
}

/// A comma at the end of a list means nothing. An empty value alone can be a variable that is not
/// set, so that one stays and is an error.
fn without_last_comma(names: &mut Vec<String>) {
    while names.len() > 1 && names.last().is_some_and(String::is_empty) {
        names.pop();
    }
}

#[derive(Args)]
struct Options {
    /// Folder for the copy. An earlier copy there is replaced, but never one with files that
    /// somebody added or changed.
    #[arg(long, default_value = DEFAULT_OUT)]
    out: PathBuf,
    /// Services to copy, separated by commas. By default, all that cloudlore covers.
    #[arg(long, value_delimiter = ',', value_parser = service_name)]
    only: Vec<String>,
    /// Stop if the profile can do more than cloudlore's read-only policy allows
    #[arg(long)]
    strict: bool,
    /// Show every request to AWS, how long it took and what went wrong, but no answers
    #[arg(long)]
    verbose: bool,
    /// For development. Only works with an endpoint on this machine.
    #[arg(long, hide = true)]
    test_allowlist: Option<PathBuf>,
}

/// An argument that only cloudlore can tell is wrong.
#[derive(Debug)]
struct WrongArgument(String);

impl fmt::Display for WrongArgument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Error for WrongArgument {}

impl WrongArgument {
    fn from(error: &impl Error) -> Self {
        Self(error.to_string())
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Cli::parse().command).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            warn(format!("Error: {error}"));
            if error.is::<WrongArgument>() {
                // As clap does for those that it finds itself.
                ExitCode::from(2)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

async fn run(command: Command) -> Result<(), Box<dyn Error>> {
    match command {
        Command::Sync {
            profile,
            mut region,
            choose,
            dry_run,
            mut options,
        } => {
            without_last_comma(&mut region);
            without_last_comma(&mut options.only);
            let work = Work::prepare(&options, &region)?;
            if dry_run {
                return print_plan(&work, region.is_empty());
            }
            // Before the questions.
            check_output_folder(&work.out)?;
            let Some(choice) = login_for_sync(profile, choose).await? else {
                say("Nothing was sent.");
                return Ok(());
            };
            let again = login::sync_command(&choice.login, &region, &options);
            let is_first = !is_copy(&work.out);
            let wanted = match region.is_empty() {
                true if choose => Wanted::Choose,
                true => Wanted::SameAsBefore,
                false => Wanted::These(region.into_iter().collect()),
            };
            if !sync(work, choice.login.profile(), wanted).await? {
                return Ok(());
            }
            if choice.was_asked {
                say(format!("Without the question next time: {again}"));
            }
            if is_first {
                let teach = login::skill_command(&options.out);
                say(format!("To let your AI agent ask it: {teach}"));
            }
            Ok(())
        }
        Command::Show { names, from } => print(&from.open()?.show(&names)?),
        Command::UsedBy { names, from } => print(&from.open()?.used_by(&names)?),
        Command::Find { text, from } => print(&from.open()?.find(text.as_deref())?),
        Command::Unused { kind, from } => print(&from.open()?.unused(kind.as_deref())?),
        Command::Diff { from } => print(&from.open()?.diff()?),
        Command::Coverage { from } => print(&from.open()?.coverage()?),
        Command::Sql { query, from } => print(&from.open()?.sql(query.as_deref())?),
        Command::Completions { shell } => {
            let mut text = Vec::new();
            generate(shell, &mut Cli::command(), "cloudlore", &mut text);
            print(&String::from_utf8(text)?)
        }
        Command::Skill { into, from } => {
            // Fails here if there is no copy. The agent can run from any folder.
            let account = from.open()?.account()?;
            let folder = fs::canonicalize(from.folder())?;
            let text = sealed(&skill(&folder, account.as_deref()));
            match into {
                None => print(&text),
                Some(into) => save_skill(&into, &text),
            }
        }
    }
}

/// `looks` is whether a sync would first look for the regions in use.
fn print_plan(work: &Work, looks: bool) -> Result<(), Box<dyn Error>> {
    check_output_folder(&work.out)?;
    let mut text = "Planned calls. Nothing was sent.\n".to_owned();
    for call in planned_calls(&work.plans, &work.allowlist, work.strict, looks)? {
        // Writing to a String cannot fail.
        let _ = writeln!(text, "  {call}");
    }
    let once = asked_once(&work.plans);
    if once.len() < work.plans.len() {
        text += "With several regions, each of them gets these calls";
        if !once.is_empty() {
            let _ = write!(text, ", except those of {}", once.join(", "));
        }
        text += ".\n";
        if looks && regions::are_known(&work.out) {
            let _ = writeln!(
                text,
                "The copy in {} knows its regions. A sync of the same account reads those, and \
                 does not send the calls that find the regions.",
                shown(&work.out)
            );
        }
    }
    print(&text)
}

struct LoginForSync {
    login: login::Choice,
    /// Whether `--profile` with this one would have saved a question.
    was_asked: bool,
}

/// The login of `profile`, or else the one that the AWS CLI would use. The user picks if nothing says
/// which of several profiles to use, or if `choose` is set. Returns nothing if the user picks none.
async fn login_for_sync(
    profile: Option<String>,
    choose: bool,
) -> Result<Option<LoginForSync>, Box<dyn Error>> {
    let known = |login| LoginForSync {
        login,
        was_asked: false,
    };
    if let Some(name) = profile {
        return Ok(Some(known(login::Choice::Profile(name))));
    }
    let mut profiles = cloudlore_aws::profiles().await?;
    let is_named = cloudlore_aws::is_login_named(&profiles);
    if is_named && !choose {
        return Ok(Some(known(login::Choice::Other)));
    }
    if let Some(left_out) = cloudlore_aws::left_out_profiles() {
        warn(left_out);
    }
    let mut other = cloudlore_aws::login_without_profile(&profiles);
    profiles.retain(Profile::has_login);
    let has_default = profiles.iter().any(|profile| profile.name == DEFAULT);
    if !is_someone_there() {
        // Without a `default`, it can only be the role of a server.
        if is_named || !has_default || profiles.len() == 1 {
            return Ok(Some(known(login::Choice::Other)));
        }
        let names: Vec<&str> = profiles.iter().map(|one| one.name.as_str()).collect();
        return Err(format!(
            "there are several AWS profiles, and nothing says which one to use: {}. Name one with \
             --profile or AWS_PROFILE",
            names.join(", ")
        )
        .into());
    }
    if !is_named && !has_default {
        // It cannot know whether there is one without asking.
        other = Some("the role of this server, if it has one");
    }
    let is_only_default = has_default && profiles.len() == 1 && other.is_none();
    if profiles.is_empty() || is_only_default {
        return Ok(Some(known(login::Choice::Other)));
    }
    let picked = login::select(&profiles, other)?;
    Ok(picked.map(|login| LoginForSync {
        was_asked: login.profile().is_some(),
        login,
    }))
}

fn print(text: &str) -> Result<(), Box<dyn Error>> {
    Ok(answer(text)?)
}

/// Must stay the same in later versions, or they would not know the skills of earlier ones.
const SEAL: &str = "\n<!-- From cloudlore, which only replaces this file if nobody changed it. ";

/// Adds a hash of the text. The next version, or a copy in another folder, has another text, so
/// comparing with that would not tell who wrote it.
fn sealed(text: &str) -> String {
    format!("{text}{SEAL}{:016x} -->\n", hash(text.as_bytes()))
}

fn is_sealed(text: &str) -> bool {
    let body = text.rsplit_once(SEAL);
    body.is_some_and(|(body, _)| sealed(body) == text)
}

fn save_skill(into: &Path, text: &str) -> Result<(), Box<dyn Error>> {
    let file = into.join("cloudlore/SKILL.md");
    if is_home(into) {
        return Err(format!(
            "{} starts with ~, which your shell did not replace with your home folder. Write the \
             whole path.",
            into.display()
        )
        .into());
    }
    // The next sync would take it for a file that someone added.
    if is_inside_copy(&file) {
        return Err(format!(
            "{} would be inside a copy that cloudlore made. Choose the skills folder of your agent, \
             such as ~/.claude/skills.",
            file.display()
        )
        .into());
    }
    let error = |error| format!("cannot write {}: {error}", file.display());
    let mut replaced = None;
    // Never replace a skill that someone else wrote or changed.
    match fs::read_to_string(&file) {
        // An earlier version left an empty one if it was stopped while it wrote.
        Ok(old) if old.is_empty() => {}
        Ok(old) if !is_sealed(&old) => {
            let file = file.display();
            return Err(format!(
                "{file} is not from cloudlore or was changed, so it was kept. Move it away to get \
                 a new one."
            )
            .into());
        }
        Ok(old) => {
            replaced = folder_of(&old)
                .filter(|old| folder_of(text) != Some(old))
                .map(str::to_owned);
        }
        // A link to nowhere. Writing would make a file wherever it points.
        Err(_) if fs::symlink_metadata(&file).is_ok_and(|info| info.is_symlink()) => {
            return Err(format!("{} is a broken link, so it was kept", file.display()).into());
        }
        Err(problem) if problem.kind() != io::ErrorKind::NotFound => {
            return Err(error(problem).into());
        }
        Err(_) => {}
    }
    fs::create_dir_all(into.join("cloudlore")).map_err(error)?;
    write_whole(&file, text).map_err(error)?;
    say(format!("Saved {}", file.display()));
    if let Some(folder) = replaced {
        say(format!(
            "It replaced the skill for the copy in {folder}, so your agent does not know that copy \
             any more. To keep both, save one of them with another --into."
        ));
    }
    Ok(())
}

/// Writes a file next to it first, because half a skill would count as one that someone changed.
fn write_whole(file: &Path, text: &str) -> io::Result<()> {
    // A link stays one.
    let file = match fs::canonicalize(file) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => file.to_owned(),
        found => found?,
    };
    let new = file.with_file_name(format!(".SKILL.md.{}", process::id()));
    let write = || {
        let mut to = fs::File::create_new(&new)?;
        to.write_all(text.as_bytes())?;
        to.sync_all()?;
        fs::rename(&new, &file)
    };
    write().inspect_err(|error| {
        if error.kind() != io::ErrorKind::AlreadyExists {
            // The first error says more.
            let _ = fs::remove_file(&new);
        }
    })
}

/// The folder of the copy that a skill is about, as the shell needs it.
fn folder_of(skill: &str) -> Option<&str> {
    let (_, rest) = skill.split_once("`--from ")?;
    Some(rest.split_once('`')?.0)
}

/// Everything that is checked before we contact AWS.
struct Work {
    allowlist: Allowlist,
    plans: Vec<Plan>,
    out: PathBuf,
    strict: Strict,
    is_verbose: bool,
}

impl Work {
    fn prepare(options: &Options, regions: &[String]) -> Result<Self, Box<dyn Error>> {
        for name in regions {
            check_region_name(name).map_err(|error| WrongArgument::from(&error))?;
        }
        let allowlist = match &options.test_allowlist {
            Some(path) => {
                let text = fs::read_to_string(path)
                    .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
                Allowlist::for_tests(&text)?
            }
            None => Allowlist::built_in()?,
        };
        let mut services = options.only.clone();
        if services.is_empty() {
            services = available_services()
                .iter()
                .map(|s| (*s).to_owned())
                .collect();
        }
        services.sort();
        services.dedup();
        let mut plans = Vec::new();
        for service in &services {
            plans.extend(match Plan::load(service) {
                Err(error) if !options.only.is_empty() => {
                    return Err(WrongArgument::from(&error).into());
                }
                plans => plans?,
            });
        }
        Ok(Self {
            allowlist,
            plans,
            out: options.out.clone(),
            strict: if options.strict {
                Strict::Yes
            } else {
                Strict::No
            },
            is_verbose: options.verbose,
        })
    }
}

/// The regions to read.
enum Wanted {
    These(BTreeSet<String>),
    /// Those of the copy that is already there, if there is one.
    SameAsBefore,
    /// Looks for them again.
    Choose,
}

/// Returns whether there is a new copy. The user can also choose to stop.
async fn sync(work: Work, profile: Option<&str>, wanted: Wanted) -> Result<bool, Box<dyn Error>> {
    // First, because it is a waste to read an account and then find no place for it.
    let output = Output::open(&work.out)?;
    let first = match &wanted {
        Wanted::These(names) => names
            .get(START_REGION)
            .or(names.first())
            .map(String::as_str),
        _ => None,
    };
    let login =
        progress::with_note(progress::LOGIN_NOTE, Box::pin(Login::start(profile, first))).await?;
    let mut client = Client::new(work.allowlist, login.endpoint, login.keys, &login.region)?;
    if work.is_verbose {
        let start = Instant::now();
        client = client.watched(move |sent| progress::show_request(sent, start.elapsed()));
    }
    let account = Sync::start(&client, &work.plans, work.strict);
    let account = progress::with_note("Still waiting for AWS to answer.", account).await;
    if let Err(CollectError::NotReadOnly(_)) = account {
        let [allow, deny] = read_only_policies();
        say(format!(
            "A role with only these two policies works. The first one:\n\n{allow}"
        ));
        say(format!("The second one:\n\n{deny}"));
    }
    let account = account?;
    // Before anything is read. It may not be the account that the user thinks of.
    say(format!(
        "Account {}, with the login of {}.",
        account.account(),
        login.source
    ));
    let own = login.has_region.then_some(login.region.as_str());
    let before = regions::of_copy(&work.out, account.account());
    let mut no_answer = BTreeSet::new();
    let (regions, is_known) = match wanted {
        Wanted::These(names) => (names, true),
        Wanted::SameAsBefore if !before.is_empty() => {
            say("Same regions as last time. --choose or --region can change them.");
            (before, true)
        }
        Wanted::SameAsBefore | Wanted::Choose => {
            match regions::find(&account, own, &before).await? {
                Found::These(regions) => (regions, true),
                Found::OnlySetup(region) => (BTreeSet::from([region]), false),
                Found::Partly {
                    regions,
                    no_answer: silent,
                } => {
                    no_answer = silent;
                    (regions, false)
                }
                Found::NoneChosen => {
                    say("No region chosen, so nothing was copied.");
                    return Ok(false);
                }
            }
        }
    };
    let names: Vec<&str> = regions.iter().map(String::as_str).collect();
    say(format!("Reading {} ...", names.join(", ")));
    let bar = progress::Bar::new(!work.is_verbose);
    let show = |progress: Progress<'_>| bar.set(progress);
    let is_asking = || client.is_waiting_for_keys();
    let mut snapshot = bar
        .during(is_asking, account.collect(&regions, &no_answer, &show))
        .await?;
    if is_known {
        let known = (REGIONS_KNOWN.to_owned(), "true".to_owned());
        snapshot.meta.extend([known]);
    }
    account.compare(&mut snapshot, &work.out);
    let compared = snapshot.write(&output)?;
    say_what_is_new(&snapshot, compared.as_deref(), &work.out);
    Ok(true)
}

/// The last lines of a sync. `compared` is what stands out next to the copy before.
fn say_what_is_new(snapshot: &Snapshot, compared: Option<&str>, out: &Path) {
    let gaps = snapshot
        .coverage
        .iter()
        .filter(|row| row.status.is_gap())
        .count();
    say(format!(
        "Done: {}, {} -> {}",
        counted(snapshot.resources.len(), "resource"),
        counted(gaps, "gap"),
        shown(out)
    ));
    if let Some(changes) = snapshot
        .changes
        .as_ref()
        .and_then(cloudlore_core::Changes::summary)
    {
        say(format!(
            "Since the copy before: {changes}. `{}` shows more.",
            diff_command(out)
        ));
    }
    if let Some(note) = compared {
        say(note);
    }
    if gaps > 0 || compared.is_some() {
        say(format!("See {}", shown(&out.join("COVERAGE.md"))));
    }
}

fn counted(count: usize, what: &str) -> String {
    format!("{count} {what}{}", if count == 1 { "" } else { "s" })
}

/// `diff` finds a copy in the usual place by itself.
fn diff_command(out: &Path) -> String {
    let mut command = "cloudlore diff".to_owned();
    if out != Path::new(DEFAULT_OUT) {
        let _ = write!(command, " --from {}", quote(&shown(out)));
    }
    command
}

fn shown(path: &Path) -> String {
    path.display().to_string()
}
