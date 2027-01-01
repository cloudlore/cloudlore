//! Asks one region, and finds out whether a failed call means that the whole sync has to stop.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use cloudlore_core::Status;
use serde_json::{Map, Value};
use tokio::sync::Mutex;

use super::answer::{Answer, Pages, next_page, no_list, open_json, status};
use super::{ACCESS_CALL, ACCESS_SERVICE, CollectError};
use crate::access::{self, Access, Details};
use crate::client::{CallError, Client, Place, caller_call};
use crate::login::Caller;
use crate::rules::{Call, Plan, Service};

/// Stops a list that never ends.
const MAX_PAGES: usize = 10_000;
/// How long a login that AWS knows counts as known. Some service may refuse it a thousand times.
const LOGIN_KNOWN: Duration = Duration::from_secs(30);

pub(super) async fn identity(client: &Client) -> Result<Caller, CollectError> {
    let sts = Service::sts()?;
    let place = Place {
        account: "",
        region: client.region(),
    };
    let failed = |error| CollectError::Account {
        error,
        region: client.region().to_owned(),
    };
    let answer = client
        .call(&sts, &caller_call(), place, &Map::new())
        .await
        .map_err(failed)?;
    Caller::of(&answer).ok_or_else(|| failed(CallError::Unreadable))
}

/// Why nothing more can be asked.
fn login_ended(error: &CallError) -> CollectError {
    match error {
        CallError::OtherLogin => CollectError::OtherLogin,
        CallError::UnknownLogin(error) => CollectError::LoginUnclear((**error).clone()),
        _ => CollectError::LoginEnded,
    }
}

/// Asks one region, and follows pages.
#[derive(Clone, Copy)]
pub(super) struct Reader<'a> {
    pub(super) client: &'a Client,
    pub(super) account: &'a str,
    pub(super) logins: &'a Logins,
}

/// What AWS said about the login after some service refused it, by region. Each region has its own
/// lock, so that a slow answer in one does not hold up the others.
pub(super) type Logins = std::sync::Mutex<HashMap<String, Arc<Mutex<Option<KnownLogin>>>>>;

pub(super) struct KnownLogin {
    asked: Instant,
    /// Another call was refused since then. So the login may have ended after all.
    refused_since: bool,
}

impl Reader<'_> {
    /// For strict mode. If the policies cannot be read, that is a no too.
    pub(super) async fn refuse_more_access(&self, login: &str) -> Result<(), CollectError> {
        let plans = Plan::load(ACCESS_SERVICE)?;
        let found = plans.iter().find_map(|plan| {
            let list = plan.list.iter().find(|l| l.call.name == ACCESS_CALL)?;
            Some((&plan.service, &list.call))
        });
        let Some((service, call)) = found else {
            let why = format!("there is no plan for {ACCESS_CALL}");
            return Err(CollectError::UnknownAccess(why));
        };
        let region = self.client.region();
        let answer = self.fetch(service, call, region, &call.input).await?;
        if answer.status != Status::Ok {
            let why = format!("{ACCESS_SERVICE}:{ACCESS_CALL}: {}", answer.reason);
            return Err(CollectError::UnknownAccess(why));
        }
        match access::judge(login, &Details::of(&answer.value)) {
            Access::ReadOnly => Ok(()),
            Access::More(why) => Err(CollectError::NotReadOnly(why)),
            Access::Unknown(why) => Err(CollectError::UnknownAccess(why.to_owned())),
        }
    }

    /// Every later call would fail too, slowly. But a service without an address in this region
    /// also gives no answer, and that is only a gap. So this asks a service that must be there.
    pub(super) async fn stop_if_offline(&self) -> Result<(), CollectError> {
        match identity(self.client).await {
            Err(CollectError::Account { error, .. }) if error.is_no_answer() => {
                Err(CollectError::Offline(error))
            }
            Err(CollectError::Account { error, .. }) if error.is_login_problem() => {
                Err(login_ended(&error))
            }
            _ => Ok(()),
        }
    }

    /// Some service refused the login. That can be only this one: keys from `sts:GetSessionToken`
    /// without an MFA code work everywhere except in IAM and most of STS. So this asks AWS whether
    /// it still knows the login, but not again for each of many refused calls.
    async fn stop_if_login_ended(&self, error: &CallError) -> Result<(), CollectError> {
        let is_ended = match error {
            CallError::Aws { code, .. } => code.starts_with("ExpiredToken"),
            error => matches!(error, CallError::OtherLogin | CallError::UnknownLogin(_)),
        };
        if is_ended {
            return Err(login_ended(error));
        }
        let login = self.known_login();
        let mut login = login.lock().await;
        if let Some(known) = &mut *login
            && known.asked.elapsed() < LOGIN_KNOWN
        {
            known.refused_since = true;
            return Ok(());
        }
        self.login_works().await?;
        *login = Some(KnownLogin {
            asked: Instant::now(),
            refused_since: false,
        });
        Ok(())
    }

    /// What is known about the login in this region.
    fn known_login(&self) -> Arc<Mutex<Option<KnownLogin>>> {
        let mut logins = self.logins.lock().unwrap_or_else(PoisonError::into_inner);
        let region = self.client.region().to_owned();
        Arc::clone(logins.entry(region).or_default())
    }

    /// Every login may make this call, so a refusal means that this one is not known. But AWS can
    /// also be too busy to answer.
    async fn login_works(&self) -> Result<(), CollectError> {
        match identity(self.client).await {
            Ok(_) => Ok(()),
            Err(CollectError::Account { error, .. }) if error.is_no_answer() => {
                Err(CollectError::Offline(error))
            }
            Err(CollectError::Account { error, .. })
                if error.is_refusal() || error == CallError::OtherLogin =>
            {
                Err(login_ended(&error))
            }
            Err(CollectError::Account { error, .. }) => Err(CollectError::LoginUnclear(error)),
            Err(other) => Err(other),
        }
    }

    /// The login can end right after AWS said that it knows it. Then the last refused calls look
    /// like gaps, and must not replace an earlier copy.
    pub(super) async fn check_login_again(&self) -> Result<(), CollectError> {
        let login = self.known_login();
        let mut login = login.lock().await;
        match &mut *login {
            Some(known) if known.refused_since => {
                self.login_works().await?;
                known.refused_since = false;
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Follows every page and merges them. If it stops early, what was found so far is kept and
    /// marked partial. The value is null if there was no answer at all.
    pub(super) async fn fetch(
        &self,
        service: &Service,
        call: &Call,
        region: &str,
        input: &Map<String, Value>,
    ) -> Result<Answer, CollectError> {
        let place = Place {
            account: self.account,
            region,
        };
        let mut input = input.clone();
        let mut tokens = HashSet::new();
        let mut merged = Pages::default();
        // For each path, how much JSON could be read, and how much not.
        let mut opened: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
        for page in 0..MAX_PAGES {
            let result = self.ask_page(service, call, place, &input).await?;
            let mut answer = match result {
                Ok(answer) => answer,
                Err(CallError::Aws { code, .. }) if page == 0 && call.not_set.contains(&code) => {
                    return Ok(Answer::ended(merged.value, Status::NotSet));
                }
                Err(error) => {
                    let failed = self.failed_page(service, region, page == 0, error, merged.value);
                    return failed.await;
                }
            };
            let odd = no_list(call, &answer);
            let next = next_page(call, &mut answer);
            for path in &call.json {
                let (good, bad) = open_json(&mut answer, path);
                let sum = opened.entry(path).or_default();
                *sum = (sum.0 + good, sum.1 + bad);
            }
            if !merged.add(answer) {
                let reason = "a page could not be read".to_owned();
                return Ok(Answer::cut_short(merged.value, reason));
            }
            if let Some(reason) = odd {
                return Ok(Answer::cut_short(merged.value, reason));
            }
            match next {
                Ok(None) => return Ok(Answer::all_pages(merged.value, &opened)),
                Err(reason) => return Ok(Answer::cut_short(merged.value, reason.to_owned())),
                Ok(Some(next)) => {
                    // The last page's values must not stay when this page has none.
                    for name in call.paging.iter().flat_map(|paging| paging.also.keys()) {
                        input.remove(name);
                    }
                    if !tokens.insert(Value::Object(next.clone()).to_string()) {
                        break;
                    }
                    input.extend(next);
                }
            }
        }
        let reason = "the list never ended".to_owned();
        Ok(Answer::cut_short(merged.value, reason))
    }

    /// Asks once more if there was no answer, but only if AWS still answers at all.
    async fn ask_page(
        &self,
        service: &Service,
        call: &Call,
        place: Place<'_>,
        input: &Map<String, Value>,
    ) -> Result<Result<Value, CallError>, CollectError> {
        let mut result = self.client.call(service, call, place, input).await;
        if result.as_ref().is_err_and(CallError::is_no_answer) {
            self.stop_if_offline().await?;
            // The network may have been gone for a moment, and it works now.
            result = self
                .client
                .call_once_more(service, call, place, input)
                .await;
        }
        Ok(result)
    }

    /// Keeps the pages in `merged`, unless this error means that the sync has to stop.
    async fn failed_page(
        &self,
        service: &Service,
        region: &str,
        is_first: bool,
        error: CallError,
        merged: Value,
    ) -> Result<Answer, CollectError> {
        let mut reason = error.to_string();
        if error.is_no_answer() {
            self.stop_if_offline().await?;
        } else if error.is_login_problem() {
            self.stop_if_login_ended(&error).await?;
            reason = refused_login(service, &error, region != self.client.region());
        }
        let status = if is_first {
            status(&error)
        } else {
            Status::Partial
        };
        Ok(Answer {
            value: merged,
            status,
            reason,
            error: is_first.then_some(error),
            is_cut_short: true,
            is_unclear: false,
        })
    }
}

/// Why a service refuses a login that works elsewhere.
fn refused_login(service: &Service, error: &CallError, is_other_region: bool) -> String {
    let why = if is_other_region {
        "This region may be switched off for this account"
    } else if service.name == "iam" {
        "These may be keys from sts:GetSessionToken without an MFA code, which IAM does not take"
    } else {
        "Other services accept it"
    };
    format!("{} refused this login ({error}). {why}.", service.name)
}
