//! When to stop asking a service that does not answer.

use std::collections::BTreeMap;

use crate::client::CallError;

/// A request without any answer takes minutes, with all its tries. After so many in a row, the rest
/// of the call is not asked, and after so many such calls in a row, nothing more of the service.
const SILENT_REQUESTS: usize = 3;
const SILENT_CALLS: usize = 3;
/// More, because an error that stays after all tries comes sooner, and can be about one resource.
const FAILED_REQUESTS: usize = 10;

/// What came of one request after all its tries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    /// AWS answered, maybe with a no.
    Answer,
    /// AWS was too busy, or something in it is broken.
    Failure,
    Silence,
}

impl Outcome {
    pub(super) fn of(error: Option<&CallError>) -> Self {
        match error {
            Some(CallError::Network(_)) => Self::Silence,
            Some(error) if error.is_temporary() => Self::Failure,
            _ => Self::Answer,
        }
    }
}

/// Calls of one service that got no answer at all, by region. Each region has its own address.
#[derive(Default)]
pub(super) struct Silence(BTreeMap<String, Calls>);

#[derive(Default)]
struct Calls {
    /// In a row, before those that run now.
    before: usize,
    /// Of those that run now at the same time.
    now: usize,
    /// Whether any that runs now got an answer. One without an answer takes longest, so what comes
    /// last says nothing about the service.
    has_answer: bool,
}

/// The requests of one call, by region.
#[derive(Default)]
pub(super) struct Requests(BTreeMap<String, InARow>);

#[derive(Default)]
struct InARow {
    silent: usize,
    /// Also those that are silent.
    failed: usize,
    /// Whether the call got any answer.
    has_answer: bool,
}

impl Silence {
    pub(super) fn note(&mut self, requests: &mut Requests, region: &str, outcome: Outcome) {
        let row = requests.0.entry(region.to_owned()).or_default();
        match outcome {
            Outcome::Answer => {
                *row = InARow {
                    has_answer: true,
                    ..InARow::default()
                };
                self.0.entry(region.to_owned()).or_default().has_answer = true;
            }
            Outcome::Failure => row.failed += 1,
            Outcome::Silence => {
                row.silent += 1;
                row.failed += 1;
            }
        }
    }

    pub(super) fn call_done(&mut self, requests: Requests) {
        for (region, row) in requests.0 {
            if row.failed > 0 && !row.has_answer {
                self.0.entry(region).or_default().now += 1;
            }
        }
    }

    /// All calls that ran at the same time are done.
    pub(super) fn all_done(&mut self) {
        for calls in self.0.values_mut() {
            let before = if calls.has_answer {
                0
            } else {
                calls.before + calls.now
            };
            *calls = Calls {
                before,
                ..Calls::default()
            };
        }
    }

    pub(super) fn is_over(&self, requests: &Requests, region: &str) -> bool {
        let is_call_over = requests
            .0
            .get(region)
            .is_some_and(|row| row.silent >= SILENT_REQUESTS || row.failed >= FAILED_REQUESTS);
        is_call_over
            || self
                .0
                .get(region)
                .is_some_and(|calls| !calls.has_answer && calls.before + calls.now >= SILENT_CALLS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANSWER: Outcome = Outcome::Answer;
    const FAILURE: Outcome = Outcome::Failure;
    const SILENCE: Outcome = Outcome::Silence;

    /// Makes one call. Returns whether the rest of it is not asked, and whether the next call is not.
    fn call(silence: &mut Silence, outcomes: &[Outcome]) -> (bool, bool) {
        let mut requests = Requests::default();
        for outcome in outcomes {
            silence.note(&mut requests, "a", *outcome);
        }
        let is_over = silence.is_over(&requests, "a");
        silence.call_done(requests);
        silence.all_done();
        // What one region does says nothing about another one.
        assert!(!silence.is_over(&Requests::default(), "b"));
        (is_over, silence.is_over(&Requests::default(), "a"))
    }

    #[test]
    fn a_silent_service_is_given_up_after_some_calls() {
        let mut silence = Silence::default();
        let mut call = |outcomes: &[Outcome]| call(&mut silence, outcomes);
        assert_eq!(call(&[SILENCE; 2]), (false, false));
        // The rest of the call, but the next one is asked.
        assert_eq!(call(&[SILENCE; 3]), (true, false));
        // An answer in between starts the count again.
        let between = [SILENCE, SILENCE, ANSWER, SILENCE, SILENCE];
        assert_eq!(call(&between), (false, false));
        assert_eq!(call(&[SILENCE]), (false, false));
        assert_eq!(call(&[]), (false, false));
        assert_eq!(call(&[SILENCE]), (false, false));
        assert_eq!(call(&[SILENCE]), (false, true));
    }

    #[test]
    fn a_service_that_only_fails_is_given_up_too() {
        let mut silence = Silence::default();
        let mut call = |outcomes: &[Outcome]| call(&mut silence, outcomes);
        assert_eq!(call(&[FAILURE; 9]), (false, false));
        assert_eq!(call(&[FAILURE; 10]), (true, false));
        assert_eq!(call(&[FAILURE, ANSWER, FAILURE]), (false, false));
        assert_eq!(call(&[FAILURE]), (false, false));
        assert_eq!(call(&[SILENCE]), (false, false));
        assert_eq!(call(&[FAILURE]), (false, true));
    }

    /// Those without an answer end last. That must not look as if the service had stopped.
    #[test]
    fn calls_at_the_same_time_count_together() {
        for (outcomes, is_over) in [
            ([ANSWER, SILENCE, SILENCE, SILENCE], false),
            ([FAILURE, SILENCE, SILENCE, SILENCE], true),
        ] {
            let mut silence = Silence::default();
            for outcome in outcomes {
                let mut requests = Requests::default();
                silence.note(&mut requests, "a", outcome);
                silence.call_done(requests);
            }
            assert_eq!(silence.is_over(&Requests::default(), "a"), is_over);
            silence.all_done();
            assert_eq!(silence.is_over(&Requests::default(), "a"), is_over);
        }
    }

    #[test]
    fn only_an_error_that_can_pass_is_no_answer() {
        let aws = |code: &str, status| CallError::Aws {
            code: code.to_owned(),
            status,
        };
        for (error, outcome) in [
            (None, ANSWER),
            (Some(aws("AccessDenied", 403)), ANSWER),
            (Some(aws("NoSuchBucket", 404)), ANSWER),
            (Some(CallError::Unreadable), ANSWER),
            (Some(aws("Throttling", 400)), FAILURE),
            (Some(aws("InternalFailure", 500)), FAILURE),
            (Some(CallError::Status(503)), FAILURE),
            (Some(CallError::Network("x")), SILENCE),
        ] {
            assert_eq!(Outcome::of(error.as_ref()), outcome, "{error:?}");
        }
    }
}
