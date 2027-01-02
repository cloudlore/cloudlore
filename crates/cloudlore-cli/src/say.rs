//! The only place that prints. `println!` stops the program if nobody reads the output any more, such
//! as after `| head`, and a sync has to finish its copy all the same.

use std::fmt::Display;
use std::io::{self, Write as _};

/// The answer of a command. A reader that stops early is no error.
pub fn answer(text: &str) -> io::Result<()> {
    match io::stdout().write_all(text.as_bytes()) {
        Err(error) if error.kind() != io::ErrorKind::BrokenPipe => Err(error),
        _ => Ok(()),
    }
}

/// A line about the work of a command, which goes on whether or not anyone reads it.
pub fn say(line: impl Display) {
    let _ = writeln!(io::stdout(), "{line}");
}

/// The same on stderr, for errors and warnings.
pub fn warn(line: impl Display) {
    let _ = writeln!(io::stderr(), "{line}");
}
