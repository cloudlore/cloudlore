//! Finds the regions of an account where something is.

use std::collections::{BTreeMap, BTreeSet};

use futures_util::{StreamExt, stream};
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
/// How many requests wait for an answer at the same time. Each region has limits of its own.
const PARALLEL: usize = 40;

/// What a look into every region says.
#[derive(Debug, Default)]
pub struct Regions {
    /// Where something was found, and what.
    pub used: BTreeMap<String, Vec<&'static str>>,
    /// Where nothing was found.
    pub nothing_found: BTreeSet<String>,
    /// Where nothing was found, but not every call worked.
    pub unclear: BTreeSet<String>,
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
    let mut all = vec![Probe {
        service: Service::tag()?,
        call: tag_call(),
        items: "ResourceTagMappingList".to_owned(),
        what: TAGGED,
    }];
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
    let asks: Vec<(&Client, &Probe)> = clients
        .iter()
        .flat_map(|client| probes.iter().map(move |probe| (client, probe)))
        .collect();
    let answers: Vec<Result<bool, CallError>> = stream::iter(&asks)
        .map(|(client, probe)| has_any(client, account, probe))
        .buffered(PARALLEL)
        .collect()
        .await;
    let mut regions = Regions::default();
    let mut unclear = BTreeSet::new();
    for ((client, probe), answer) in asks.into_iter().zip(answers) {
        let name = client.region();
        match answer {
            Ok(true) => regions
                .used
                .entry(name.to_owned())
                .or_default()
                .push(probe.what),
            Ok(false) => {
                regions.nothing_found.insert(name.to_owned());
            }
            Err(_) => {
                unclear.insert(name.to_owned());
            }
        }
    }
    unclear.retain(|name| !regions.used.contains_key(name));
    let used = &regions.used;
    regions
        .nothing_found
        .retain(|name| !used.contains_key(name) && !unclear.contains(name));
    regions.unclear = unclear;
    for what in regions.used.values_mut() {
        // Tags add nothing if the things themselves were found.
        if what.len() > 1 {
            what.retain(|what| *what != TAGGED);
        }
    }
    Ok(regions)
}

/// Whether this region has something of its own. Stops at the first page that says so.
async fn has_any(client: &Client, account: &str, probe: &Probe) -> Result<bool, CallError> {
    let region = client.region();
    let place = Place { account, region };
    let mut input = probe.call.input.clone();
    for _ in 0..MAX_EMPTY_PAGES {
        let mut answer = client
            .call(&probe.service, &probe.call, place, &input)
            .await?;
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
