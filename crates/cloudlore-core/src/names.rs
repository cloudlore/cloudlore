//! Names of files and folders, made from names that AWS returned.

use std::collections::{HashMap, HashSet};

const MAX_LENGTH: usize = 100;

/// Gives out folder names that are safe and unique within one folder.
#[derive(Default)]
pub(crate) struct Names {
    /// Lower case, because macOS treats `Jobs` and `jobs` as the same file.
    used: HashSet<String>,
    /// The last number that a name got. Thousands of servers can have the same one.
    last: HashMap<String, usize>,
}

impl Names {
    /// Turns a name from AWS into a safe one. AWS names are treated as hostile.
    pub(crate) fn claim(&mut self, original: &str) -> String {
        let clean = clean(original);
        if clean == original && self.used.insert(clean.to_lowercase()) {
            return clean;
        }
        let hash = hash(original.as_bytes());
        let unique = format!("{clean}-{hash:016x}");
        let mut candidate = unique.clone();
        let last = self.last.entry(unique.to_lowercase()).or_insert(1);
        while !self.used.insert(candidate.to_lowercase()) {
            *last += 1;
            candidate = format!("{unique}-{last}");
        }
        candidate
    }
}

/// Keeps plain ASCII letters, digits and a few symbols. The result is never empty, never
/// starts with a dot or a hyphen, and never contains a slash. For commands such as `grep x *`, a
/// name with a hyphen would be an option.
fn clean(original: &str) -> String {
    let mut clean: String = original
        .chars()
        .take(MAX_LENGTH)
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' | '.' | '+' | '=' | '@' => c,
            _ => '_',
        })
        .collect();
    if clean.is_empty() || clean.starts_with(['.', '-']) {
        clean.insert(0, '_');
    }
    clean
}

/// FNV-1a. Only tells texts apart, so it does not need to be secure: `claim` also handles
/// two names with the same hash. Unlike the standard library's hash, it never changes.
///
/// # Examples
///
/// ```
/// // Copies on the disk have these numbers, so they must stay the same.
/// assert_eq!(cloudlore_core::hash(b"jobs"), 0x41b9_0dde_2944_6fdd);
/// ```
pub fn hash(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_names_do_not_change() {
        assert_eq!(Names::default().claim("jobs-dlq.fifo"), "jobs-dlq.fifo");
    }

    #[test]
    fn hostile_names_stay_inside_the_folder() {
        let long = "a".repeat(5000);
        for name in [
            "",
            ".",
            "..",
            "/",
            "../../.ssh/config",
            "/etc/passwd",
            "a/b",
            "a\\b",
            "a\0b",
            "a\nb",
            ".git",
            "-rf",
            "--help",
            "-",
            "~",
            "名前",
            "\u{202e}txt",
            &long,
        ] {
            let claimed = Names::default().claim(name);
            assert!(!claimed.is_empty() && claimed.len() < 200, "{claimed}");
            // A dot hides it, and commands such as `grep x *` take a hyphen for an option.
            assert!(!claimed.starts_with(['.', '-']), "{claimed}");
            assert!(
                claimed
                    .chars()
                    .all(|c| c.is_ascii_graphic() && c != '/' && c != '\\')
            );
        }
    }

    #[test]
    fn names_that_are_taken_get_the_next_free_number() {
        let mut names = Names::default();
        let hash = hash(b"web");
        names.claim(&format!("web-{hash:016x}-3"));
        let claimed: Vec<String> = (0..4).map(|_| names.claim("web")).collect();
        let expected = ["web", "web-HASH", "web-HASH-2", "web-HASH-4"];
        let hash = format!("{hash:016x}");
        assert_eq!(claimed, expected.map(|name| name.replace("HASH", &hash)));
    }

    #[test]
    fn similar_names_never_collide() {
        let mut names = Names::default();
        let claimed: HashSet<String> = ["Jobs", "jobs", "JOBS", "a/b", "a_b", "a?b", "a/b"]
            .iter()
            .map(|name| names.claim(name).to_lowercase())
            .collect();
        assert_eq!(claimed.len(), 7);
    }
}
