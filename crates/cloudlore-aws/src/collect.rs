//! Runs a call plan. The same code serves every service.

mod also;
mod answer;
mod detail;
mod join;
mod list;
mod merge;
mod paths;
mod planned;
mod progress;
mod reader;
mod run;
mod silence;
mod tags;
#[cfg(test)]
mod tests;

use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashSet};
use std::path::Path;
use std::sync::Arc;

use cloudlore_core::{Changes, FieldRules, HideError, Hider, Snapshot};
use futures_util::stream;
use futures_util::{StreamExt, TryStreamExt};
use thiserror::Error;
use tokio::sync::SetOnce;

use crate::client::{CallError, Client};
use crate::links::Finder;
use crate::login::{Caller, START_REGION};
use crate::regions::{self, LookError, Regions};
use crate::rules::{ArnFix, Plan, RuleError, arn_fixes, field_rules};

pub(crate) use answer::{next_page, no_list};
pub(crate) use paths::{fill, items, text_at};
pub(crate) use planned::tag_call;
pub use planned::{asked_once, planned_calls};
pub use progress::Progress;

use planned::is_regional;
use progress::Steps;
use reader::{Logins, Reader, identity};
use run::Run;

/// Has what belongs to no region, such as the certificates of CloudFront.
const HOME: &str = START_REGION;
/// How many regions are read at the same time.
const PARALLEL_REGIONS: usize = 4;
/// Says what every user and role may do.
const ACCESS_SERVICE: &str = "iam";
const ACCESS_CALL: &str = "GetAccountAuthorizationDetails";
/// Why there is nothing from a region that could not be reached when cloudlore looked for the ones in use.
const NO_ANSWER: &str = "AWS did not answer in this region, so nothing was asked there";
/// Reads the tags of many resources at once.
const TAG_CALL: &str = "GetResources";

/// Why a sync stops without a new copy. Everything else that goes wrong is a gap in the copy.
#[derive(Debug, Error)]
pub enum CollectError {
    /// A built-in rule file is broken. That is a mistake in cloudlore, not in the account.
    #[error(transparent)]
    Rules(#[from] RuleError),
    /// No client could be made for a region.
    #[error("cannot read this region: {0}")]
    Region(CallError),
    /// The patterns that find secrets are broken. Found before the first request.
    #[error(transparent)]
    Hide(#[from] HideError),
    /// Found before the first request.
    #[error("the built-in link patterns are broken: {0}")]
    Links(#[from] regex::Error),
    /// The first request did not work, or its answer has no account ID.
    #[error(
        "could not find out which account this is (sts:GetCallerIdentity): {error}{}",
        where_to_look(error, region)
    )]
    Account {
        /// What went wrong with the request.
        error: CallError,
        /// Where it was sent.
        region: String,
    },
    /// AWS knew the login at the start and refuses it now.
    #[error("the AWS login stopped working during the sync. It may have expired.")]
    LoginEnded,
    /// It got new keys, and they are not of the account and the role or user of the start.
    #[error(
        "the AWS login is now of another account, role or user than at the start of the sync, so \
         cloudlore stopped"
    )]
    OtherLogin,
    /// The login may still work, but AWS gave no clear answer when asked about it.
    #[error(
        "a service refused the login, and cloudlore could not find out whether the login still \
         works (sts:GetCallerIdentity): {0}. Try again."
    )]
    LoginUnclear(CallError),
    /// Not even the request that must always work got an answer.
    #[error("AWS stopped answering during the sync ({0}). Check the network and try again.")]
    Offline(CallError),
    /// Only this region does not work. For any other region that is a gap.
    #[error(
        "{region} does not work ({reason}), and the services without a region are read there. \
         Leave it out with --region, or try again."
    )]
    HomeRegion {
        /// Where the services without a region are read.
        region: String,
        /// Why it does not work, as text for the user.
        reason: String,
    },
    /// Holds what the login may do besides reading.
    #[error("strict mode refuses this profile: {0}. Use a role that only has cloudlore's policy.")]
    NotReadOnly(String),
    /// Holds why its policies could not be read or judged.
    #[error("strict mode cannot tell what this profile may do: {0}")]
    UnknownAccess(String),
    /// Holds the name of the service. Found before the first request.
    #[error("none of the calls for {0} are approved yet. See rules/allowlist/{0}.toml")]
    NothingApproved(String),
}

/// For the first call. Later, the network and the region did work.
fn where_to_look(error: &CallError, region: &str) -> String {
    // Every account has the first region. AWS knows no login in one that is switched off.
    let is_unknown = ["InvalidClientTokenId", "UnrecognizedClientException"];
    match error {
        CallError::Aws { code, .. }
            if is_unknown.contains(&&**code) && region != START_REGION
                || code == "RegionDisabledException" =>
        {
            return format!(". Check whether the region {region:?} is switched on for the account");
        }
        CallError::Network(_) => {}
        _ => return String::new(),
    }
    format!(
        ". Check the network, the proxy if you use one, and whether the region {region:?} exists. If your \
         network has a proxy with its own certificate, name the file with it in AWS_CA_BUNDLE."
    )
}

/// Whether to stop if the login can do more than read configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Strict {
    /// Stop, also if the policies of the login cannot be read.
    Yes,
    /// Do not look at what the login may do.
    No,
}

/// A sync with a login that works.
pub struct Sync<'a> {
    client: &'a Client,
    plans: &'a [Plan],
    finder: Finder,
    fixes: Vec<ArnFix>,
    hider: Hider,
    field_rules: FieldRules,
    account: String,
    logins: Logins,
}

impl<'a> Sync<'a> {
    /// Finds out which account this is. In strict mode, also what the login may do.
    pub async fn start(
        client: &'a Client,
        plans: &'a [Plan],
        strict: Strict,
    ) -> Result<Self, CollectError> {
        // Everything that can be wrong with the rules must fail before the first call.
        let finder = Finder::new()?;
        let fixes = arn_fixes()?;
        let field_rules = field_rules(plans)?;
        let hider = Hider::new(plans.iter().flat_map(Plan::sensitive).cloned().collect())?;
        for plan in plans {
            let approved = plan.list.iter().any(|list| {
                let http = list.call.http.as_deref();
                client
                    .may_call(&plan.service.name, &list.call.name, http)
                    .is_ok()
            });
            if !approved {
                return Err(CollectError::NothingApproved(plan.service.name.clone()));
            }
        }
        let caller = identity(client).await?;
        client.belongs_to(&caller);
        let Caller { account, arn, .. } = caller;
        let sync = Self {
            client,
            plans,
            finder,
            fixes,
            hider,
            field_rules,
            account,
            logins: Logins::default(),
        };
        if strict == Strict::Yes {
            sync.reader(client).refuse_more_access(&arn).await?;
        }
        Ok(sync)
    }

    /// Notes in `snapshot` what is different from the copy in `out`.
    pub fn compare(&self, snapshot: &mut Snapshot, out: &Path) {
        let changes = Changes::since(out, snapshot, &self.hider, &self.field_rules);
        // A copy that nobody can read must not block a sync.
        snapshot.changes = changes.unwrap_or_else(|_| Some(Changes::unknown()));
    }

    /// The 12 digits of the account ID.
    pub fn account(&self) -> &str {
        &self.account
    }

    fn reader<'b>(&'b self, client: &'b Client) -> Reader<'b> {
        Reader {
            client,
            account: &self.account,
            logins: &self.logins,
        }
    }

    /// The regions where something was found. Nothing if no service is asked in every region.
    pub async fn look(&self) -> Result<Option<Regions>, LookError> {
        if !self.plans.iter().any(is_regional) {
            return Ok(None);
        }
        regions::look(self.client, &self.account).await.map(Some)
    }

    /// Reads these regions. Those in `no_answer` are only gaps, and nothing is asked there.
    pub async fn collect(
        &self,
        regions: &BTreeSet<String>,
        no_answer: &BTreeSet<String>,
        report: &dyn Fn(Progress<'_>),
    ) -> Result<Snapshot, CollectError> {
        // What belongs to no region is read there. AWS keeps most of that in us-east-1.
        let home = regions.get(HOME).or(regions.first());
        let home = home.map_or(self.client.region(), String::as_str);
        let others = regions
            .iter()
            .map(String::as_str)
            .filter(|name| *name != home);
        let client = |region| self.client.in_region(region).map_err(CollectError::Region);
        let home = client(home)?;
        let others = others.map(client).collect::<Result<Vec<_>, _>>()?;
        let count = |plan: &Plan| {
            let steps = plan.list.len() + plan.join.len() + plan.detail.len();
            steps
                * if is_regional(plan) {
                    1 + others.len()
                } else {
                    1
                }
        };
        let steps = Steps {
            report,
            total: self.plans.iter().map(count).sum(),
            done: Cell::new(0),
            shown: Cell::new(0.0),
            found: Cell::new(0),
        };
        let clients = [&home].into_iter().chain(&others);
        let runs = clients.map(|client| self.region(client, &home, &steps));
        let mut runs = in_order(runs, PARALLEL_REGIONS).await?;
        let mut read: Vec<&str> = runs.iter().map(|run| run.reader.client.region()).collect();
        read.sort_unstable();
        let silent = no_answer.iter().filter(|name| !regions.contains(*name));
        let silent = silent.map(|name| client(name));
        let silent = silent.collect::<Result<Vec<_>, _>>()?;
        for client in &silent {
            let mut run = self.run(client, &steps);
            run.nothing_worked(self.plans, NO_ANSWER)?;
            runs.push(run);
        }
        Ok(self.merge(runs, &read))
    }

    /// Nothing was read yet.
    fn run<'b>(&'b self, client: &'b Client, steps: &'b Steps<'b>) -> Run<'b> {
        Run {
            steps,
            reader: self.reader(client),
            hider: &self.hider,
            tags: Arc::new(SetOnce::new()),
            all_listed: false,
            incomplete: HashSet::new(),
            found: Vec::new(),
            coverage: Vec::new(),
            named: Vec::new(),
            silence: RefCell::default(),
        }
    }

    /// Reads one region. If only this one does not work, that is a gap.
    async fn region<'b>(
        &'b self,
        client: &'b Client,
        home: &'b Client,
        steps: &'b Steps<'b>,
    ) -> Result<Run<'b>, CollectError> {
        let is_home = client.region() == home.region();
        let mut reading = self.run(client, steps);
        let error = match reading.plans(self.plans, is_home).await {
            Ok(()) => return Ok(reading),
            Err(error) => error,
        };
        let reason = match &error {
            CollectError::LoginEnded => {
                "this region refused the login. It may be switched off for this account".to_owned()
            }
            CollectError::Offline(error) => format!("AWS did not answer in this region: {error}"),
            _ => return Err(error),
        };
        if is_home {
            // The login started in another region. If that one still works, this is not the login.
            let elsewhere = self.client.region() != home.region()
                && self.reader(self.client).stop_if_offline().await.is_ok();
            let region = home.region().to_owned();
            return Err(if elsewhere {
                CollectError::HomeRegion { region, reason }
            } else {
                error
            });
        }
        if self.reader(home).stop_if_offline().await.is_err() {
            return Err(error);
        }
        let mut failed = self.run(client, steps);
        failed.nothing_worked(self.plans, &reason)?;
        Ok(failed)
    }
}

/// Does several things, some at the same time, and returns the results in the order of `all`.
/// Not with `buffered`: there, one that is slow holds up everything after it.
async fn in_order<T>(
    all: impl IntoIterator<Item = impl Future<Output = Result<T, CollectError>>>,
    at_once: usize,
) -> Result<Vec<T>, CollectError> {
    let numbered = all.into_iter().enumerate();
    let mut done: Vec<(usize, T)> = stream::iter(numbered)
        .map(|(position, one)| async move { one.await.map(|one| (position, one)) })
        .buffer_unordered(at_once)
        .try_collect()
        .await?;
    done.sort_unstable_by_key(|(position, _)| *position);
    Ok(done.into_iter().map(|(_, one)| one).collect())
}
