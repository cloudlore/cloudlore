//! When new keys are asked for, and whose they may be.

use std::sync::atomic::AtomicUsize;

use aws_credential_types::provider::error::CredentialsError;
use aws_credential_types::provider::{Result as Answer, future};

use super::*;

fn caller(arn: &str, id: &str) -> Caller {
    Caller {
        account: arn.split(':').nth(4).unwrap().to_owned(),
        arn: arn.to_owned(),
        id: Some(id.to_owned()),
    }
}

fn keys(token: &str) -> Credentials {
    Credentials::new("id", "secret", Some(token.to_owned()), None, "test")
}

/// Gives `answer`, and counts how often it was asked.
#[derive(Debug)]
struct Source {
    answer: fn() -> Answer,
    /// Like a program that waits for a person who is not there.
    is_silent: bool,
    asked: Arc<AtomicUsize>,
}

impl ProvideCredentials for Source {
    fn provide_credentials<'a>(&'a self) -> future::ProvideCredentials<'a>
    where
        Self: 'a,
    {
        self.asked.fetch_add(1, Ordering::SeqCst);
        if self.is_silent {
            future::ProvideCredentials::new(std::future::pending())
        } else {
            future::ProvideCredentials::ready((self.answer)())
        }
    }
}

fn login(answer: fn() -> Answer, is_silent: bool) -> (Keys, Arc<AtomicUsize>) {
    let asked = Arc::new(AtomicUsize::new(0));
    let source = Source {
        answer,
        is_silent,
        asked: Arc::clone(&asked),
    };
    let keys = Keys::new(keys("old"), SharedCredentialsProvider::new(source));
    (keys, asked)
}

const ROLE: &str = "arn:aws:sts::111122223333:assumed-role/reader/a";

#[test]
fn only_the_name_of_a_session_may_change() {
    let role = caller(ROLE, "AROA1:a");
    let user = caller("arn:aws:iam::111122223333:user/team/x", "AIDA1");
    assert!(role.is_same(&caller(
        "arn:aws:sts::111122223333:assumed-role/reader/b",
        "AROA1:b"
    )));
    assert!(user.is_same(&user.clone()));
    for (old, arn, id) in [
        (&role, ROLE, "AROA2:a"),
        (
            &role,
            "arn:aws:sts::111122223333:assumed-role/admin/a",
            "AROA1:a",
        ),
        (
            &role,
            "arn:aws:sts::999999999999:assumed-role/reader/a",
            "AROA1:a",
        ),
        (&user, "arn:aws:iam::111122223333:user/team/y", "AIDA1"),
        (&user, "arn:aws:iam::111122223333:user/team/x", "AIDA2"),
        (&user, "arn:aws:iam::111122223333:root", "111122223333"),
    ] {
        assert!(!old.is_same(&caller(arn, id)), "{arn} {id}");
    }
    let mut elsewhere = role.clone();
    elsewhere.account = "999999999999".to_owned();
    assert!(!role.is_same(&elsewhere));
    // Nobody can tell.
    let mut nameless = role;
    nameless.arn.clear();
    assert!(!nameless.is_same(&nameless.clone()));
}

#[tokio::test]
async fn a_source_is_not_asked_again_if_only_the_check_got_no_answer() {
    let (login, asked) = login(|| Ok(keys("new")), false);
    let old = login.current().await;
    // Before the first answer, nobody knows whom new ones have to be of.
    let none = login.instead_of(&old, Need::Now, async |_| panic!()).await;
    assert!(none.unwrap().is_none());
    assert_eq!(asked.load(Ordering::SeqCst), 0);

    let role = caller(ROLE, "AROA1:a");
    login.belong_to(&role);
    let lost = CallError::Network("x");
    let answer = async |_: &Credentials| Err(lost.clone());
    let soon = login.instead_of(&old, Need::Soon, answer).await;
    assert!(soon.unwrap().is_none());
    // The old ones still work, so this waits until they do not.
    let soon = login.instead_of(&old, Need::Soon, async |_| panic!()).await;
    assert!(soon.unwrap().is_none());
    let now = login.instead_of(&old, Need::Now, answer).await;
    assert_eq!(now.err(), Some(lost.clone()));
    let now = login.instead_of(&old, Need::Now, async |_| Ok(role.clone()));
    let new = now.await.unwrap().unwrap();
    assert_eq!(new.session_token(), Some("new"));
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    // A request that still has the old ones gets these too.
    let same = login.instead_of(&old, Need::Now, async |_| panic!()).await;
    assert!(Arc::ptr_eq(&same.unwrap().unwrap(), &new));
    // AWS refuses these at once, so others would not help.
    let none = login.instead_of(&new, Need::Now, async |_| panic!()).await;
    assert!(none.unwrap().is_none());
    assert_eq!(asked.load(Ordering::SeqCst), 1);
}

/// The old ones go on as long as they work. After that, no request gets those of someone else.
#[tokio::test]
async fn keys_of_someone_else_are_never_used() {
    let (login, asked) = login(|| Ok(keys("new")), false);
    login.belong_to(&caller(ROLE, "AROA1:a"));
    let old = login.current().await;
    let other = async |_: &Credentials| Ok(caller(ROLE, "AROA2:a"));
    let soon = login.instead_of(&old, Need::Soon, other).await;
    assert!(soon.unwrap().is_none());
    for _ in 0..2 {
        let now = login.instead_of(&old, Need::Now, async |_| panic!()).await;
        assert_eq!(now.err(), Some(CallError::OtherLogin));
    }
    assert!(Arc::ptr_eq(&login.current().await, &old));
    assert_eq!(asked.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_source_without_others_is_asked_once() {
    let same: fn() -> Answer = || Ok(keys("old"));
    let refuses: fn() -> Answer = || Err(CredentialsError::provider_error("x"));
    // Some only have new ones when the old ones ended.
    for (answer, expected) in [(same, 2), (refuses, 1)] {
        let (login, asked) = login(answer, false);
        login.belong_to(&caller(ROLE, "AROA1:a"));
        let old = login.current().await;
        for need in [Need::Soon, Need::Soon, Need::Now, Need::Now] {
            let none = login.instead_of(&old, need, async |_| panic!()).await;
            assert!(none.unwrap().is_none());
        }
        assert_eq!(asked.load(Ordering::SeqCst), expected);
    }
}

/// Otherwise a sync at night waits for somebody until the morning.
#[tokio::test(start_paused = true)]
async fn a_program_that_waits_for_a_person_has_a_time_limit() {
    let (login, _) = login(|| Ok(keys("new")), true);
    login.belong_to(&caller(ROLE, "AROA1:a"));
    let old = login.current().await;
    let start = tokio::time::Instant::now();
    {
        let asking = login.instead_of(&old, Need::Now, async |_| panic!());
        let mut asking = std::pin::pin!(asking);
        let minute = tokio::time::timeout(Duration::from_mins(1), &mut asking);
        assert!(minute.await.is_err() && login.is_waiting());
        assert!(asking.await.unwrap().is_none());
    }
    assert_eq!(start.elapsed().as_secs(), 5 * 60);
    assert!(!login.is_waiting());
}
