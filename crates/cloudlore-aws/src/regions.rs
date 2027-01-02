//! Finds the regions of an account where something is.

use std::collections::{BTreeMap, BTreeSet};

use futures_util::future::join_all;
use serde_json::{Map, Value};

use crate::client::{CallError, Client, Place, is_region};
use crate::collect::{items, next_page, no_list, tag_call, text_at};
use crate::rules::{Call, Plan, RuleError, Service};

/// The list calls that are made in every region, and what they find, as the user sees it.
const PROBES: [(&str, &str, &str); 6] = [
    ("ec2", "DescribeInstances", "servers"),
    ("ecs", "ListClusters", "containers"),
    ("lambda", "ListFunctions", "functions"),
    ("rds", "DescribeDBInstances", "databases"),
    ("dynamodb", "ListTables", "tables"),
    ("sqs", "ListQueues", "queues"),
];
/// Finds the rest, if it has or had tags.
const TAGGED: &str = "things with tags";
/// AWS can return empty pages before one that has something.
const MAX_EMPTY_PAGES: usize = 5;

/// What a look into every region says.
#[derive(Debug, Default)]
pub struct Regions {
    /// Where something was found, and what.
    pub used: BTreeMap<String, Vec<&'static str>>,
    /// Where nothing was found.
    pub nothing_found: BTreeSet<String>,
    /// Where nothing was found, but not every call worked.
    pub unclear: BTreeSet<String>,
    /// Where no call got an answer, such as behind a firewall.
    pub no_answer: BTreeSet<String>,
}

struct Probe {
    service: Service,
    call: Call,
    /// Where the list is in the answer.
    items: String,
    what: &'static str,
}

/// The calls that a look makes, by service.
pub(crate) fn calls() -> Result<Vec<(Service, Call)>, RuleError> {
    let mut all = vec![(service("ec2")?, regions_call())];
    all.extend(probes()?.into_iter().map(|p| (p.service, p.call)));
    Ok(all)
}

fn service(name: &str) -> Result<Service, RuleError> {
    let plans = Plan::load(name)?;
    let plan = plans.into_iter().next();
    plan.map(|plan| plan.service)
        .ok_or_else(|| RuleError::UnknownService(name.to_owned()))
}

fn regions_call() -> Call {
    Call {
        name: "DescribeRegions".to_owned(),
        ..Call::default()
    }
}

fn probes() -> Result<Vec<Probe>, RuleError> {
    let mut all = Vec::new();
    for (name, call, what) in PROBES {
        let plans = Plan::load(name)?;
        let found = plans.into_iter().find_map(|plan| {
            let list = plan.list.into_iter().find(|list| list.call.name == call)?;
            let items = list.find.first()?.items.clone();
            Some((plan.service, list.call, items))
        });
        let (service, call, items) =
            found.ok_or_else(|| RuleError::UnknownService(format!("{name}:{call}")))?;
        all.push(Probe {
            service,
            call,
            items,
            what,
        });
    }
    all.push(Probe {
        service: Service::tag()?,
        call: tag_call(),
        items: "ResourceTagMappingList".to_owned(),
        what: TAGGED,
    });
    Ok(all)
}

/// Asks for the regions that the account has switched on, and then in each one what is there.
pub(crate) async fn look(client: &Client, account: &str) -> Result<Regions, LookError> {
    let probes = probes()?;
    let place = Place {
        account,
        region: client.region(),
    };
    let call = regions_call();
    let answer = client
        .call(&service("ec2")?, &call, place, &Map::new())
        .await?;
    let names: BTreeSet<&str> = items(&answer, "regionInfo")
        .into_iter()
        .filter_map(|item| text_at(item, "regionName"))
        // It becomes part of a host name and a folder name.
        .filter(|name| is_region(name))
        .collect();
    if names.is_empty() {
        return Err(CallError::Unreadable.into());
    }
    let clients = names.into_iter().map(|name| client.in_region(name));
    let clients = clients.collect::<Result<Vec<Client>, _>>()?;
    // All at once. The client limits how many requests are on their way, and each region has limits
    // of its own.
    let looks = clients.iter().map(|client| ask(client, account, &probes));
    let mut regions = Regions::default();
    for (client, answers) in clients.iter().zip(join_all(looks).await) {
        let found = probes.iter().zip(&answers);
        let found = found.filter(|(_, answer)| matches!(answer, Ok(true)));
        let mut what: Vec<&str> = found.map(|(probe, _)| probe.what).collect();
        // Tags add nothing if the things themselves were found.
        if what.len() > 1 {
            what.retain(|what| *what != TAGGED);
        }
        let is_silent = |answer: &Result<_, CallError>| {
            let error = answer.as_ref().err();
            error.is_some_and(CallError::is_no_answer)
        };
        let name = client.region().to_owned();
        if !what.is_empty() {
            regions.used.insert(name, what);
        } else if answers.iter().all(Result::is_ok) {
            regions.nothing_found.insert(name);
        } else if answers.iter().all(is_silent) {
            regions.no_answer.insert(name);
        } else {
            regions.unclear.insert(name);
        }
    }
    Ok(regions)
}

/// The answers of one region, in the order of `probes`. If the first question gets no answer in all its
/// tries, the others get one try. Otherwise a region that cannot be reached takes minutes.
async fn ask(client: &Client, account: &str, probes: &[Probe]) -> Vec<Result<bool, CallError>> {
    let Some((first, rest)) = probes.split_first() else {
        return Vec::new();
    };
    let first = has_any(client, account, first, false).await;
    let is_lost = first.as_ref().is_err_and(CallError::is_no_answer);
    let rest = rest.iter();
    let rest = rest.map(|probe| has_any(client, account, probe, is_lost));
    let mut answers = vec![first];
    answers.extend(join_all(rest).await);
    answers
}

/// Whether this region has something of its own. Stops at the first page that says so.
/// With `is_lost`, each question gets one try.
async fn has_any(
    client: &Client,
    account: &str,
    probe: &Probe,
    is_lost: bool,
) -> Result<bool, CallError> {
    let region = client.region();
    let place = Place { account, region };
    let mut input = probe.call.input.clone();
    for _ in 0..MAX_EMPTY_PAGES {
        let (service, call) = (&probe.service, &probe.call);
        let mut answer = if is_lost {
            client.call_once_more(service, call, place, &input).await?
        } else {
            client.call(service, call, place, &input).await?
        };
        // An answer with something else in it is not an empty one.
        if no_list(&probe.call, &answer).is_some() {
            return Err(CallError::Unreadable);
        }
        let mut found = items(&answer, &probe.items);
        if probe.what == TAGGED {
            found.retain(|item| is_in(item, region));
        }
        if !found.is_empty() {
            return Ok(true);
        }
        match next_page(&probe.call, &mut answer) {
            Ok(None) => return Ok(false),
            Ok(Some(next)) => input.extend(next),
            Err(_) => return Err(CallError::Unreadable),
        }
    }
    // Nobody read the rest, so this must not be left out silently.
    Err(CallError::Unreadable)
}

/// AWS also lists buckets, and in us-east-1 what belongs to no region. Those are read anyway.
fn is_in(item: &Value, region: &str) -> bool {
    text_at(item, "ResourceARN").and_then(|arn| arn.split(':').nth(3)) == Some(region)
}

/// Why no region could be looked at. A call that fails in one region is no error.
#[derive(Debug, thiserror::Error)]
pub enum LookError {
    /// A rule file for one of the calls is broken.
    #[error(transparent)]
    Rules(#[from] RuleError),
    /// AWS did not say which regions the account has.
    #[error("ec2:DescribeRegions: {0}")]
    Call(#[from] CallError),
}
