//! When to stop asking a service that does not answer.

use std::collections::BTreeMap;

/// A request without any answer takes minutes, with all its tries. After so many in a row, the rest
/// of the call is not asked, and after so many such calls in a row, nothing more of the service.
const SILENT_REQUESTS: usize = 3;
const SILENT_CALLS: usize = 3;

/// Requests of one service that got no answer at all, by region. Each region has its own address.
#[derive(Default)]
pub(super) struct Silence(BTreeMap<String, Silent>);

#[derive(Default)]
struct Silent {
    /// In a row, in the current call.
    requests: usize,
    /// Whether the current call got any answer.
    has_answer: bool,
    /// In a row, before the current call.
    calls: usize,
}

impl Silence {
    pub(super) fn note(&mut self, region: &str, is_answer: bool) {
        let silent = self.0.entry(region.to_owned()).or_default();
        if is_answer {
            *silent = Silent {
                has_answer: true,
                ..Silent::default()
            };
        } else {
            silent.requests += 1;
        }
    }

    pub(super) fn call_done(&mut self) {
        for silent in self.0.values_mut() {
            if silent.requests > 0 && !silent.has_answer {
                silent.calls += 1;
            }
            (silent.requests, silent.has_answer) = (0, false);
        }
    }

    pub(super) fn is_over(&self, region: &str) -> bool {
        self.0.get(region).is_some_and(|silent| {
            silent.requests >= SILENT_REQUESTS || silent.calls >= SILENT_CALLS
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_silent_service_is_given_up_after_some_calls() {
        let mut silence = Silence::default();
        let mut call = |answers: &[bool]| {
            for is_answer in answers {
                silence.note("a", *is_answer);
            }
            let is_over = silence.is_over("a");
            silence.call_done();
            // What one region does says nothing about another one.
            assert!(!silence.is_over("b"));
            (is_over, silence.is_over("a"))
        };
        assert_eq!(call(&[false, false]), (false, false));
        // The rest of the call, but the next one is asked.
        assert_eq!(call(&[false, false, false]), (true, false));
        // An answer in between starts the count again.
        assert_eq!(call(&[false, false, true, false, false]), (false, false));
        assert_eq!(call(&[false]), (false, false));
        assert_eq!(call(&[]), (false, false));
        assert_eq!(call(&[false]), (false, false));
        assert_eq!(call(&[false]), (false, true));
    }
}
