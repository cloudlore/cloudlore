//! When requests start, without sending any.

use futures_util::future::join_all;

use super::*;
use crate::rules::Plan;

fn plan(service: &str) -> Plan {
    Plan::load(service).unwrap().remove(0)
}

fn call(name: &str) -> Call {
    Call {
        name: name.to_owned(),
        ..Call::default()
    }
}

/// How long it took until `many` of these calls had started. Each takes `each` to answer.
async fn starts(
    paces: &Paces,
    service: &Service,
    name: &str,
    many: usize,
    each: Duration,
) -> Vec<Duration> {
    let (all, call, first) = (Semaphore::new(60), call(name), Instant::now());
    let one = || async {
        let start = paces.start(service, &call, &all).await;
        let at = start.at - first;
        tokio::time::sleep(each).await;
        at
    };
    let mut times = join_all((0..many).map(|_| one())).await;
    times.sort_unstable();
    times
}

/// Answers can take long, and then many requests wait for a free place. They must still not start
/// together afterwards.
#[tokio::test]
async fn a_quota_also_holds_if_all_places_are_taken() {
    let (paces, lambda) = (Paces::default(), plan("lambda").service);
    let slow = Duration::from_millis(600);
    // Takes all places of the service for a while.
    let others = starts(&paces, &lambda, "NotInAnyQuota", PER_SERVICE, slow);
    let with = starts(&paces, &lambda, "GetPolicy", 5, Duration::ZERO);
    let (_, times) = tokio::join!(others, with);
    assert!(times[0] >= Duration::from_millis(550), "{times:?}");
    // Half of 15 a second leaves 133 ms between two.
    for pair in times.windows(2) {
        assert!(pair[1] >= pair[0] + Duration::from_millis(130), "{times:?}");
    }
}

#[tokio::test]
async fn a_service_cannot_take_the_places_of_the_others() {
    let (paces, all) = (Paces::default(), Semaphore::new(60));
    let (sqs, ec2) = (plan("sqs").service, plan("ec2").service);
    let mut silent = Vec::new();
    for _ in 0..PER_SERVICE {
        silent.push(paces.start(&sqs, &call("ListQueues"), &all).await);
    }
    let wait = Duration::from_millis(50);
    let calls = call("ListQueues");
    let one_more = paces.start(&sqs, &calls, &all);
    assert!(tokio::time::timeout(wait, one_more).await.is_err());
    let calls = call("DescribeVpcs");
    let other = paces.start(&ec2, &calls, &all);
    assert!(tokio::time::timeout(wait, other).await.is_ok());
    drop(silent);
    let calls = call("ListQueues");
    let one_more = paces.start(&sqs, &calls, &all);
    assert!(tokio::time::timeout(wait, one_more).await.is_ok());
}

/// AWS counts them apart, so only the service that is too busy has to wait.
#[tokio::test]
async fn a_throttled_service_waits_alone_and_then_goes_on_slowly() {
    let (paces, all) = (Paces::default(), Semaphore::new(60));
    let (sqs, ec2) = (plan("sqs").service, plan("ec2").service);
    let refused = paces.start(&sqs, &call("ListQueues"), &all).await;
    let also = paces.start(&sqs, &call("ListQueues"), &all).await;
    refused.was_too_fast(Duration::from_millis(300));
    // It was on its way already, so it does not count once more.
    also.was_too_fast(Duration::from_millis(300));
    assert_eq!(refused.pace.state().gap, FIRST_GAP);
    drop((refused, also));
    let other = starts(&paces, &ec2, "DescribeVpcs", 20, Duration::ZERO);
    let busy = starts(&paces, &sqs, "ListQueues", 5, Duration::ZERO);
    let (other, busy) = tokio::join!(other, busy);
    assert!(other[19] < Duration::from_millis(250), "{other:?}");
    assert!(busy[0] >= Duration::from_millis(290), "{busy:?}");
    for pair in busy.windows(2) {
        assert!(pair[1] >= pair[0] + FIRST_GAP, "{busy:?}");
    }
}

#[tokio::test]
async fn the_gap_grows_to_a_limit_and_goes_away_again() {
    let (paces, all) = (Paces::default(), Semaphore::new(60));
    let sqs = plan("sqs").service;
    for _ in 0..8 {
        paces.of(&sqs).state().last_start = None;
        let start = paces.start(&sqs, &call("ListQueues"), &all).await;
        start.was_too_fast(Duration::ZERO);
    }
    assert_eq!(paces.of(&sqs).state().gap, LONGEST_GAP);
    paces.of(&sqs).state().last_start = None;
    let start = paces.start(&sqs, &call("ListQueues"), &all).await;
    for _ in 0..400 {
        start.was_slow_enough();
    }
    assert_eq!(paces.of(&sqs).state().gap, Duration::ZERO);
}

/// Otherwise a service that is busy for the whole sync would cost many minutes.
#[tokio::test]
async fn a_service_that_refuses_everything_is_not_asked_again_for_ever() {
    let (paces, all) = (Paces::default(), Semaphore::new(60));
    let sqs = plan("sqs").service;
    let start = paces.start(&sqs, &call("ListQueues"), &all).await;
    assert!(start.was_too_fast(Duration::ZERO));
    let long_ago = Instant::now().checked_sub(HOPELESS);
    start.pace.state().refused_since = long_ago;
    assert!(!start.was_too_fast(Duration::ZERO));
    // One answer, and there is hope again.
    start.was_slow_enough();
    assert!(start.was_too_fast(Duration::ZERO));
}

/// REST and HTTP APIs count together.
#[tokio::test]
async fn two_plans_can_share_a_quota() {
    let (one, two) = (plan("apigateway").service, plan("apigatewayv2").service);
    let paces = Paces::default();
    let rest = starts(&paces, &one, "GetStages", 3, Duration::ZERO);
    let http = starts(&paces, &two, "GetStages", 3, Duration::ZERO);
    let (mut times, http) = tokio::join!(rest, http);
    times.extend(http);
    times.sort_unstable();
    for pair in times.windows(2) {
        assert!(pair[1] >= pair[0] + Duration::from_millis(200), "{times:?}");
    }
}
