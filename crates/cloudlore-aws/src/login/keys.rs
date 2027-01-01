//! The keys that sign the requests, and how to get new ones when they end.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use aws_credential_types::provider::{ProvideCredentials, SharedCredentialsProvider};
use aws_credential_types::{Credentials, StaticStabilityEligible};
use serde_json::Value;
use tokio::sync::Mutex;

use super::error::may_work_later;
use crate::client::CallError;
use crate::collect::text_at;

/// With less time left than this, it asks for new keys. The AWS library only renews those of `aws login`
/// if they have less than 5 minutes left, so this must be shorter.
const SOON: Duration = Duration::from_mins(2);
/// How long the source of the login may take for new keys. The program in `credential_process` can wait
/// for a person, who may have left since the start. All requests wait with it.
const LONGEST_RENEWAL: Duration = Duration::from_mins(5);
/// New keys are not replaced in this time. AWS gives none that end so soon, so if they do not work or
/// say that they end, others would not help.
const SETTLED: Duration = Duration::from_mins(1);

/// The keys of a login, in memory only, and where they come from. All regions share them.
pub struct Keys {
    source: SharedCredentialsProvider,
    /// Held while new ones are asked for, so that all requests wait for the same answer.
    state: Mutex<State>,
    /// Who they were of at the start. Until this is known, there are no new ones.
    caller: OnceLock<Caller>,
    is_waiting: AtomicBool,
}

struct State {
    keys: Arc<Credentials>,
    /// When these replaced others.
    since: Option<Instant>,
    /// The source was asked for the next ones because these end soon.
    was_asked: bool,
    /// From the source, but AWS could not be asked whose they are.
    unknown: Option<Arc<Credentials>>,
    /// Why there are no others. Then nothing asks again.
    end: Option<End>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    /// The source has no others, or did not give them.
    NoOthers,
    /// The new ones are of another account, role or user.
    OtherCaller,
}

/// Why new keys are needed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Need {
    /// The old ones still work, but not for long.
    Soon,
    /// AWS says that they ended.
    Now,
}

/// Whose keys these are, as `sts:GetCallerIdentity` says it.
#[derive(Clone, Debug)]
pub(crate) struct Caller {
    /// 12 digits.
    pub(crate) account: String,
    /// Empty if the answer has none.
    pub(crate) arn: String,
    id: Option<String>,
}

impl Caller {
    /// Nothing if the answer has no account ID.
    pub(crate) fn of(answer: &Value) -> Option<Self> {
        let text = |name| text_at(answer, name).map(str::to_owned);
        Some(Self {
            // It becomes a folder name.
            account: text("Account")
                .filter(|id| id.len() == 12 && id.chars().all(|c| c.is_ascii_digit()))?,
            arn: text("Arn").unwrap_or_default(),
            id: text("UserId"),
        })
    }

    /// Whether both are the same user, or the same role. Most tools give each session of a role a new
    /// name, so that name does not count. A role that was made again under the same name has another ID.
    fn is_same(&self, other: &Self) -> bool {
        // arn:aws:sts::<account>:assumed-role/<role>/<session>, and <ID of the role>:<session>
        let who = |caller: &Self| match caller.arn.rsplit_once('/') {
            Some((role, _)) if role.contains(":assumed-role/") => role.to_owned(),
            _ => caller.arn.clone(),
        };
        let id = |caller: &Self| {
            let id = caller.id.as_deref().unwrap_or_default();
            id.split(':').next().map(str::to_owned)
        };
        self.account == other.account
            && !self.arn.is_empty()
            && who(self) == who(other)
            && id(self) == id(other)
    }
}

impl From<Credentials> for Keys {
    /// These cannot be renewed.
    fn from(keys: Credentials) -> Self {
        let source = SharedCredentialsProvider::new(keys.clone());
        Self::new(keys, source)
    }
}

impl Keys {
    pub(super) fn new(keys: Credentials, source: SharedCredentialsProvider) -> Self {
        Self {
            source,
            state: Mutex::new(State {
                keys: Arc::new(keys),
                since: None,
                was_asked: false,
                unknown: None,
                end: None,
            }),
            caller: OnceLock::new(),
            is_waiting: AtomicBool::new(false),
        }
    }

    /// New keys must be of this one. Only the first call counts.
    pub(crate) fn belong_to(&self, caller: &Caller) {
        self.caller.get_or_init(|| caller.clone());
    }

    /// Waits if new ones are on their way.
    pub(crate) async fn current(&self) -> Arc<Credentials> {
        Arc::clone(&self.state.lock().await.keys)
    }

    /// Whether the source of the login is asked for new keys right now. It may ask a person.
    pub(crate) fn is_waiting(&self) -> bool {
        self.is_waiting.load(Ordering::Relaxed)
    }

    /// Keys that replace `old`, if the source of the login has some. Requests that need them at the same
    /// time get the same ones. `caller_of` asks AWS whose the new ones are, and nothing else is
    /// signed with them if they are not of the same caller as at the start.
    ///
    /// Fails if nothing can go on with this login, or if AWS could not be asked.
    pub(crate) async fn instead_of(
        &self,
        old: &Arc<Credentials>,
        need: Need,
        caller_of: impl AsyncFnOnce(&Credentials) -> Result<Caller, CallError>,
    ) -> Result<Option<Arc<Credentials>>, CallError> {
        let mut state = self.state.lock().await;
        if !Arc::ptr_eq(&state.keys, old) {
            return Ok(Some(Arc::clone(&state.keys)));
        }
        let Some(caller) = self.caller.get() else {
            return Ok(None);
        };
        // The old ones may still work, and then the sync can come to its end with them.
        let refused = |error| match need {
            Need::Soon => Ok(None),
            Need::Now => Err(error),
        };
        match state.end {
            Some(End::OtherCaller) => return refused(CallError::OtherLogin),
            Some(End::NoOthers) => return Ok(None),
            None => {}
        }
        let is_new = state.since.is_some_and(|since| since.elapsed() < SETTLED);
        if is_new || need == Need::Soon && state.was_asked {
            return Ok(None);
        }
        state.was_asked = true;
        let new = match state.unknown.take() {
            Some(new) => new,
            None => match self.ask(old, need).await {
                Ok(new) => Arc::new(new),
                Err(end) => {
                    state.end = end;
                    return Ok(None);
                }
            },
        };
        match caller_of(&new).await {
            Ok(found) if found.is_same(caller) => {
                *state = State {
                    keys: Arc::clone(&new),
                    since: Some(Instant::now()),
                    was_asked: false,
                    unknown: None,
                    end: None,
                };
                Ok(Some(new))
            }
            Ok(_) => {
                state.end = Some(End::OtherCaller);
                refused(CallError::OtherLogin)
            }
            // Nobody knows whose they are, and the next request asks again.
            Err(error) if error.is_temporary() => {
                state.unknown = Some(new);
                // Without any answer, whoever asked finds out whether the network is gone. Otherwise
                // each request would go through all tries again, one after the other.
                refused(if error.is_no_answer() {
                    error
                } else {
                    CallError::UnknownLogin(Box::new(error))
                })
            }
            Err(_) => {
                state.end = Some(End::NoOthers);
                Ok(None)
            }
        }
    }

    /// Asks the source of the login once. If that fails, says whether this is the end. The error itself
    /// can have parts of answers and commands, so it goes no further.
    async fn ask(&self, old: &Credentials, need: Need) -> Result<Credentials, Option<End>> {
        if need == Need::Now {
            // The library would return the same ones of `aws login` while their time is not over.
            if let Some(source) = old.get_property::<StaticStabilityEligible>() {
                source.notify_invalidated(&old.clone().into());
            }
        }
        let answer = {
            let _waiting = Waiting::start(&self.is_waiting);
            tokio::time::timeout(LONGEST_RENEWAL, self.source.provide_credentials()).await
        };
        let new = match answer {
            Ok(Ok(new)) => new,
            // The network may be back when these keys end.
            Ok(Err(error)) if need == Need::Soon && may_work_later(&error) => return Err(None),
            // A person may have said no, so nobody asks a second time.
            Ok(Err(_)) | Err(_) => return Err(Some(End::NoOthers)),
        };
        let is_same = new.access_key_id() == old.access_key_id()
            && new.session_token() == old.session_token();
        match (is_same, need) {
            (false, _) => Ok(new),
            // Some sources only have new ones when the old ones ended.
            (true, Need::Soon) => Err(None),
            (true, Need::Now) => Err(Some(End::NoOthers)),
        }
    }
}

/// Whether these keys end soon, or already did. Many do not say when they end.
pub(crate) fn end_soon(keys: &Credentials) -> bool {
    left(keys).is_some_and(|left| left < SOON)
}

/// Whether the time of these keys is over.
pub(crate) fn have_ended(keys: &Credentials) -> bool {
    left(keys).is_some_and(|left| left.is_zero())
}

fn left(keys: &Credentials) -> Option<Duration> {
    let end = keys.expiry()?;
    Some(end.duration_since(SystemTime::now()).unwrap_or_default())
}

/// Ends also if nobody waits for the answer any more.
struct Waiting<'a>(&'a AtomicBool);

impl<'a> Waiting<'a> {
    fn start(flag: &'a AtomicBool) -> Self {
        flag.store(true, Ordering::Relaxed);
        Self(flag)
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests;
