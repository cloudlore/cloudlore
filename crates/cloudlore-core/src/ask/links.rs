//! Follows the links from and to a resource, except those of policies.

use std::collections::{HashSet, VecDeque};
use std::fmt::Write as _;

use super::network::Network;
use super::text::Groups;
use super::{AskError, Copy, MAX_DETAIL, POLICY_KINDS, Resource};
use crate::database::{FROM_USED, is_own_part, not_used};
use crate::markdown::{cut, shown, value};
use crate::on_its_own::{OUTSIDE, OnItsOwn};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Direction {
    Uses,
    UsedBy,
}

/// Why no link to a resource does not mean that nothing uses it.
pub(super) struct Doubts {
    /// It runs or is needed on its own.
    pub(super) own: Vec<String>,
    /// Something that can use it is not in the copy.
    pub(super) missing: Vec<String>,
}

/// What to say besides the links.
#[derive(Default)]
pub(super) struct NoLinks {
    /// If there are none.
    pub(super) none: String,
    /// If there are some. Can be empty.
    pub(super) besides: String,
    /// Whether `none` already says that there can be more.
    pub(super) is_doubtful: bool,
}

impl Copy {
    fn doubts(
        &self,
        resource: &Resource,
        network: &Network,
        reasons: &[OnItsOwn],
    ) -> rusqlite::Result<Doubts> {
        // With security groups, the answer says who may connect.
        let is_new = |reason: &&OnItsOwn| **reason != OnItsOwn::Address || network.text.is_empty();
        let own = reasons.iter().filter(is_new);
        let mut doubts = Doubts {
            own: own.map(|reason| reason.doubt(shown)).collect(),
            missing: Vec::new(),
        };
        if self.is_incomplete()? {
            doubts.missing.push("this copy is INCOMPLETE".to_owned());
        }
        if !self.left_out_services()?.is_empty() {
            let why = "some services were not read";
            doubts.missing.push(why.to_owned());
        }
        if !self.unseen.about(&resource.full_kind()).is_empty() {
            let why = "not all use of this type is read";
            doubts.missing.push(why.to_owned());
        }
        Ok(doubts)
    }

    /// What to say about who uses a resource, besides the links. `more` says where the rest is.
    pub(super) fn no_links(
        &self,
        resource: &Resource,
        network: &Network,
        more: &str,
    ) -> Result<NoLinks, AskError> {
        let reasons = self.on_its_own(resource)?;
        let doubts = self.doubts(resource, network, &reasons)?;
        let arrives = reasons
            .iter()
            .find(|reason| matches!(reason, OnItsOwn::Arrives(_)));
        let besides = arrives.map(|reason| format!("Besides, {}.\n", reason.doubt(shown)));
        Ok(NoLinks {
            none: network.hint(&doubts, more),
            besides: besides.unwrap_or_default(),
            is_doubtful: network.has_others
                || !(doubts.own.is_empty() && doubts.missing.is_empty()),
        })
    }

    /// Whether `unused` has it in one of its lists, and not only because what uses it is not in this
    /// copy. Then cloudlore may just not collect that.
    fn is_unused(&self, resource: &Resource) -> rusqlite::Result<bool> {
        let query = format!(
            "r.id = ?1 AND NOT EXISTS (SELECT 1 FROM links l WHERE l.from_id = r.id
                 AND l.kind IN ('attached_to', 'used_by') AND l.to_id IS NULL)
             AND {}",
            not_used()
        );
        Ok(!self.resources(&query, &resource.id)?.is_empty())
    }

    /// Follows the links of a resource, and then those of what it finds. Policies are left out.
    pub(super) fn links(
        &self,
        text: &mut String,
        resource: &Resource,
        direction: Direction,
        no_links: &NoLinks,
    ) -> Result<(), AskError> {
        let (this, other) = match direction {
            Direction::Uses => ("from_id", "to_id"),
            Direction::UsedBy => ("to_id", "from_id"),
        };
        // These start at what is used. A disk is attached to a server, which needs it.
        let own_use = match direction {
            Direction::Uses => String::new(),
            Direction::UsedBy => format!(
                "UNION SELECT kind, detail, to_id, to_ref, source_field, 1,
                     to_id IS NULL AND is_pattern FROM links
                 WHERE from_id = ?1 AND kind IN {FROM_USED}"
            ),
        };
        let mut query = self.db.prepare(&format!(
            "SELECT DISTINCT kind, detail, {other}, to_ref, source_field, 0,
                 {other} IS NULL AND is_pattern FROM links
             WHERE {this} = ?1 AND kind NOT IN {POLICY_KINDS} {own_use} ORDER BY kind, detail"
        ))?;
        let mut waiting = VecDeque::from([resource.clone()]);
        let mut seen = HashSet::from([resource.id.clone()]);
        // What to say, and who it is said about. Those of the resource itself come first.
        let (mut direct, mut indirect) = (Groups::default(), Groups::default());
        while let Some(at) = waiting.pop_front() {
            let is_first = at.id == resource.id;
            let mut rows = query.query([&at.id])?;
            while let Some(row) = rows.next()? {
                let kind: String = row.get(0)?;
                let detail: String = row.get(1)?;
                let id: Option<String> = row.get(2)?;
                let end = match &id {
                    Some(id) => self.by_id(id)?,
                    None => None,
                };
                let is_own_use: bool = row.get(5)?;
                // Everything is in some network, and what else is there says little. A mention
                // is too weak to follow. They are shown all the same. What needs a server does not need all of its disks.
                let leads_on = match direction {
                    Direction::Uses => !["in_network", "mentions"].contains(&&*kind),
                    Direction::UsedBy => !is_own_use,
                };
                let is_part = direction == Direction::UsedBy
                    && !is_own_use
                    && end
                        .as_ref()
                        .is_some_and(|end| is_own_part(&at.full_kind(), &kind, &end.full_kind()));
                let label = if let Some(end) = &end {
                    end.label()
                } else {
                    let to = value(&cut(&row.get::<_, String>(3)?, 300));
                    // Several here have the name, and nobody knows which one it is.
                    let is_shared = row.get(6)? && !to.contains(['*', '?', '$']);
                    if is_shared {
                        to
                    } else {
                        format!("{to} (not in this copy)")
                    }
                };
                let shown_kind = value(&kind);
                let mut what = match (direction, is_first) {
                    (_, true) => shown_kind,
                    (Direction::UsedBy, false) if !is_own_use => {
                        format!("{shown_kind} {}", at.label())
                    }
                    (_, false) => format!("{} {shown_kind}", at.label()),
                };
                if !detail.is_empty() {
                    let _ = write!(what, " ({})", value(&cut(&detail, MAX_DETAIL)));
                }
                if is_part {
                    what.push_str(" (its own part)");
                }
                if kind == "mentions" && is_first {
                    let _ = write!(what, " in {}", value(&row.get::<_, String>(4)?));
                }
                let is_new = end.as_ref().is_none_or(|end| !seen.contains(&end.id));
                if is_first {
                    direct.add(what, label);
                } else if is_new {
                    indirect.add(what, label);
                }
                if let Some(end) = end.filter(|_| is_new && leads_on) {
                    seen.insert(end.id.clone());
                    waiting.push_back(end);
                }
            }
        }
        let found = Found {
            direct,
            indirect,
            is_unused: direction == Direction::UsedBy && self.is_unused(resource)?,
        };
        found.write(text, direction, no_links);
        Ok(())
    }
}

/// What links to a resource, or what it links to.
struct Found {
    direct: Groups,
    /// Through those above
    indirect: Groups,
    /// Whether `unused` lists the resource all the same. It knows which links say nothing about use.
    is_unused: bool,
}

impl Found {
    fn write(self, text: &mut String, direction: Direction, no_links: &NoLinks) {
        let Self {
            direct,
            indirect,
            is_unused,
        } = self;
        let title = match direction {
            Direction::Uses => "Uses",
            Direction::UsedBy => "Used by",
        };
        let none = &no_links.none;
        if direct.is_empty() {
            let _ = writeln!(text, "{title}: {none}");
        } else {
            let _ = writeln!(text, "{title}:");
            direct.write(text);
        }
        if is_unused && !direct.is_empty() {
            let _ = writeln!(text, "None of these is a use. Other than that: {none}");
        }
        if is_unused && !no_links.is_doubtful {
            let _ = writeln!(text, "{OUTSIDE}");
        }
        if !is_unused && !direct.is_empty() {
            text.push_str(&no_links.besides);
        }
        if !indirect.is_empty() {
            let _ = writeln!(text, "{title}, through those:");
            indirect.write(text);
        }
        if direction == Direction::UsedBy && !(direct.is_empty() && indirect.is_empty()) {
            text.push_str(
                "Not followed: whose policies allow access to those, and what uses the things they \
                 are attached to. Ask `used-by` for them if it matters.\n",
            );
        }
    }
}
