//! How far a sync is.

use std::cell::Cell;

/// How far a sync is. Holds nothing that AWS said, except how much was found.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Progress<'a> {
    /// The service being read.
    pub service: &'a str,
    /// From 0 to 1. Counts the steps of the plan, not the time they take. Never goes back.
    pub part: f64,
    /// How many were found so far, in all regions.
    pub resources: usize,
}

/// Counts the steps of all plans. A step is one entry of a plan, however many requests it needs.
pub(super) struct Steps<'a> {
    pub(super) report: &'a dyn Fn(Progress<'_>),
    pub(super) total: usize,
    pub(super) done: Cell<usize>,
    pub(super) shown: Cell<f64>,
    /// Resources so far, in all regions.
    pub(super) found: Cell<usize>,
}

impl Steps<'_> {
    /// `asked` of `asks` requests of the current step have an answer.
    #[expect(clippy::cast_precision_loss, reason = "only for a progress bar")]
    pub(super) fn show(&self, service: &str, asked: usize, asks: usize) {
        let step = asked as f64 / asks.max(1) as f64;
        let part = (self.done.get() as f64 + step) / self.total.max(1) as f64;
        // A step can ask again for something, and then starts over.
        self.shown.set(part.clamp(self.shown.get(), 1.0));
        (self.report)(Progress {
            service,
            part: self.shown.get(),
            resources: self.found.get(),
        });
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    #[test]
    fn progress_counts_steps_and_never_goes_back() {
        let seen = RefCell::new(Vec::new());
        let steps = Steps {
            report: &|progress| seen.borrow_mut().push((progress.part * 100.0).round()),
            total: 4,
            done: Cell::new(0),
            shown: Cell::new(0.0),
            found: Cell::new(0),
        };
        steps.show("sqs", 0, 0);
        steps.show("sqs", 1, 2);
        // The same step asks again.
        steps.show("sqs", 0, 3);
        steps.done.set(1);
        steps.show("sqs", 0, 1);
        steps.done.set(4);
        steps.show("ssm", 0, 1);
        steps.show("ssm", 1, 1);
        assert_eq!(*seen.borrow(), [0.0, 13.0, 13.0, 25.0, 100.0, 100.0]);
    }
}
