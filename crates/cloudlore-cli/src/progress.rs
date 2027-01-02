//! Shows how far a sync is, on one line that is rewritten and then removed.

use std::cell::RefCell;
use std::fmt::Write as _;
use std::io::{self, IsTerminal, Write};
use std::time::{Duration, Instant};

use cloudlore_aws::{Progress, Sent};

const WIDTH: usize = 24;
/// Also moves the clock on while one call takes long.
const REDRAW: Duration = Duration::from_millis(100);

/// Shorter waits say nothing.
const WORTH_SHOWING: Duration = Duration::from_millis(100);

/// After this long, people start to wonder whether anything happens.
const LONG: Duration = Duration::from_secs(5);

/// Shown if a login, or a new one during a sync, takes long.
pub const LOGIN_NOTE: &str = "\
    Still waiting for the AWS login. If it comes from a program, that may be waiting for you.";

/// Waits for `work`, and says `note` on stderr if that takes long.
pub async fn with_note<T>(note: &str, work: impl Future<Output = T>) -> T {
    let mut work = std::pin::pin!(work);
    tokio::select! {
        result = &mut work => return result,
        () = tokio::time::sleep(LONG) => {}
    }
    // A note is not worth an error.
    let _ = writeln!(io::stderr(), "{note}");
    work.await
}

/// Written to stderr, and only if a person is looking. A log or a script gets nothing.
pub struct Bar {
    start: Instant,
    is_on: bool,
    text: RefCell<Option<State>>,
}

struct State {
    service: String,
    part: f64,
    resources: usize,
}

impl Bar {
    /// `is_wanted` is false if something else writes to the screen.
    pub fn new(is_wanted: bool) -> Self {
        let is_simple = std::env::var_os("TERM").is_none_or(|term| term == "dumb");
        Self {
            start: Instant::now(),
            is_on: is_wanted && io::stderr().is_terminal() && !is_simple,
            text: RefCell::new(None),
        }
    }

    pub fn set(&self, progress: Progress<'_>) {
        self.text.replace(Some(State {
            service: progress.service.to_owned(),
            part: progress.part,
            resources: progress.resources,
        }));
    }

    /// Shows the bar until `work` is done. Whatever comes next starts on a clean line, also after
    /// an error. While `is_asking`, a program may ask the user for the login, so the line is theirs.
    pub async fn during<T>(
        &self,
        is_asking: impl Fn() -> bool,
        work: impl Future<Output = T>,
    ) -> T {
        if !self.is_on {
            return work.await;
        }
        let mut work = std::pin::pin!(work);
        let mut clock = tokio::time::interval(REDRAW);
        let (mut asking_since, mut is_noted) = (None, false);
        let result = loop {
            tokio::select! {
                result = &mut work => break result,
                _ = clock.tick() => {
                    if !is_asking() {
                        (asking_since, is_noted) = (None, false);
                        self.draw();
                    } else if asking_since.is_none() {
                        asking_since = Some(Instant::now());
                        let _ = write!(io::stderr(), "\r\x1b[K");
                    } else if !is_noted && asking_since.is_some_and(|since| since.elapsed() > LONG) {
                        is_noted = true;
                        let _ = writeln!(io::stderr(), "{LOGIN_NOTE}");
                    }
                }
            }
        };
        // A bar is not worth an error.
        let _ = write!(io::stderr(), "\r\x1b[K");
        result
    }

    fn draw(&self) {
        if let Some(state) = &*self.text.borrow() {
            let line = line(state, self.start.elapsed());
            let mut error = io::stderr().lock();
            let _ = write!(error, "\r{line}\x1b[K").and_then(|()| error.flush());
        }
    }
}

/// For `--verbose`. On stderr, so that it can go to a file of its own.
pub fn show_request(sent: &Sent<'_>, time: Duration) {
    // A log is not worth an error.
    let _ = writeln!(io::stderr(), "{}", request_line(sent, time));
}

/// The time since the start, the call, how long AWS took, and what came of it.
fn request_line(sent: &Sent<'_>, time: Duration) -> String {
    let mut line = format!(
        "{:>7.2}s {}:{} {} {:.2}s ",
        time.as_secs_f64(),
        sent.service,
        sent.call,
        sent.region,
        sent.took.as_secs_f64(),
    );
    match sent.error {
        None => line.push_str("ok"),
        Some(error) => line.push_str(&error.to_string()),
    }
    if sent.attempt > 1 || sent.is_tried_again {
        let _ = write!(line, ", try {}", sent.attempt);
    }
    if sent.is_tried_again {
        line.push_str(", trying again");
    }
    if sent.held >= WORTH_SHOWING {
        let held = sent.held.as_secs_f64();
        let _ = write!(line, ", held back {held:.2}s before");
    }
    line
}

/// At most 79 characters, so that it stays one line.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    reason = "only for a progress bar, and `part` is from 0 to 1"
)]
fn line(state: &State, time: Duration) -> String {
    let part = state.part.clamp(0.0, 1.0);
    let full = (part * WIDTH as f64) as usize;
    // Rounded down, so 100 means that everything was read.
    let percent = (part * 100.0) as usize;
    let seconds = time.as_secs();
    let time = if seconds < 60 {
        format!("{seconds}s")
    } else {
        format!("{}m {:02}s", seconds / 60, seconds % 60)
    };
    format!(
        "{}{} {percent:>3}%  {:<14} {} found  {time}",
        "█".repeat(full),
        "░".repeat(WIDTH - full),
        state.service,
        state.resources,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(part: f64, seconds: u64) -> String {
        let state = State {
            service: "secretsmanager".into(),
            part,
            resources: 1_234_567,
        };
        line(&state, Duration::from_secs(seconds))
    }

    #[test]
    fn a_request_that_was_held_back_says_so() {
        let line = |held| {
            let sent = Sent {
                service: "logs",
                call: "ListTags",
                region: "eu-west-1",
                attempt: 1,
                held: Duration::from_millis(held),
                took: Duration::from_millis(250),
                error: None,
                is_tried_again: false,
            };
            request_line(&sent, Duration::from_millis(12_340))
        };
        assert_eq!(line(99), "  12.34s logs:ListTags eu-west-1 0.25s ok");
        let held = "  12.34s logs:ListTags eu-west-1 0.25s ok, held back 1.50s before";
        assert_eq!(line(1500), held);
    }

    #[test]
    fn the_line_is_short_and_never_says_100_too_early() {
        assert!(at(0.0, 0).starts_with(&format!("{}   0%  ", "░".repeat(24))));
        assert!(at(0.5, 5).starts_with(&format!("{}{}  50%", "█".repeat(12), "░".repeat(12))));
        assert!(at(0.999, 5).contains("░  99%"));
        assert!(at(1.0, 5).starts_with(&format!("{} 100%", "█".repeat(24))));
        assert!(at(7.0, 5).contains(" 100%"));
        assert!(at(0.5, 59).ends_with("1234567 found  59s"));
        assert!(at(0.5, 605).ends_with("  10m 05s"));
        assert!(at(1.0, 60_000).chars().count() <= 79);
    }
}
