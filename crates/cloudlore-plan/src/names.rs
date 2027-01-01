//! Comparing the names of fields, types and calls.

/// Words that say nothing about which resource is meant. A field with such a name never
/// counts as a match by itself.
const GENERIC: &[&str] = &[
    "account",
    "amazonresource",
    "attribute",
    "boolean",
    "count",
    "date",
    "description",
    "double",
    "float",
    "integer",
    "item",
    "key",
    "long",
    "max",
    "maxitem",
    "maxresult",
    "message",
    "owner",
    "path",
    "reason",
    "region",
    "request",
    "resource",
    "state",
    "status",
    "string",
    "tag",
    "taggableresource",
    "time",
    "timestamp",
    "type",
    "url",
    "value",
    "version",
];

/// What an ID looks like: an ARN, or a plain ID or name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Arn,
    Id,
    Name,
    Url,
}

/// The last word of a field name, when it says what sort of ID it is.
const ENDINGS: &[(&str, Kind)] = &[
    ("Identifier", Kind::Id),
    ("identifier", Kind::Id),
    ("Name", Kind::Name),
    ("name", Kind::Name),
    ("Arn", Kind::Arn),
    ("ARN", Kind::Arn),
    ("arn", Kind::Arn),
    ("Url", Kind::Url),
    ("URL", Kind::Url),
    ("Id", Kind::Id),
    ("ID", Kind::Id),
    ("id", Kind::Id),
];

/// `Policies` becomes `Policy`. Good enough to compare two names, not for real English.
pub fn singular(name: &str) -> String {
    let cut = |n: usize| name[..name.len() - n].to_string();
    if name.ends_with("ies") {
        return cut(3) + "y";
    }
    if ["sses", "iases", "xes", "tches"]
        .iter()
        .any(|end| name.ends_with(end))
    {
        return cut(2);
    }
    if name.ends_with('s') && !["ss", "us", "is"].iter().any(|end| name.ends_with(end)) {
        return cut(1);
    }
    name.to_string()
}

/// Splits `clusterArns` into `cluster` and `Arn`. The first part is in lower case.
pub fn split(name: &str) -> (String, Option<Kind>) {
    let single = singular(name);
    for (ending, kind) in ENDINGS {
        if let Some(rest) = single.strip_suffix(ending) {
            // A lower case ending only counts as the whole name, so `grid` stays `grid`.
            if rest.is_empty() || ending.starts_with(|c: char| c.is_ascii_uppercase()) {
                return (singular(rest).to_lowercase(), Some(*kind));
            }
        }
    }
    (single.to_lowercase(), None)
}

/// True for names such as `Id`, `Name`, `ResourceArn` or `Status`.
pub fn is_generic(name: &str) -> bool {
    let (thing, kind) = split(name);
    // `KeyId` is specific, but `Key` alone could be anything.
    thing.is_empty()
        || is_token(name)
        || (GENERIC.contains(&thing.as_str()) && !(thing == "key" && kind.is_some()))
}

/// True for type names that many unrelated fields share, such as `String` or `arnType`.
pub fn is_generic_type(name: &str) -> bool {
    if name.to_lowercase().contains("string") {
        return true;
    }
    let short = name.strip_suffix("Type").unwrap_or(name);
    is_generic(short)
}

/// True for fields that only say where the next page starts.
pub fn is_token(name: &str) -> bool {
    let lower = name.to_lowercase();
    if lower.starts_with("exclusivestart") || lower.starts_with("lastevaluated") {
        return true;
    }
    // WAF wants this one back before it changes something, and not to go on.
    lower != "locktoken" && lower.ends_with("token")
        || lower.ends_with("marker")
        || lower.ends_with("markertype")
}

/// The thing a read call is about, and whether its name is a plural.
/// `ListClusters` gives `cluster` and true.
pub fn subject(call: &str) -> (String, bool) {
    let noun = READ_PREFIXES
        .iter()
        .find_map(|prefix| call.strip_prefix(prefix))
        .unwrap_or(call);
    let single = singular(noun);
    let plural = single != noun;
    (single.to_lowercase(), plural)
}

const READ_PREFIXES: [&str; 3] = ["List", "Describe", "Get"];

pub fn is_read_call(call: &str) -> bool {
    READ_PREFIXES.iter().any(|prefix| call.starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_split_into_thing_and_kind() {
        assert_eq!(split("clusterArns"), ("cluster".into(), Some(Kind::Arn)));
        assert_eq!(split("cluster"), ("cluster".into(), None));
        assert_eq!(
            split("DBInstanceIdentifier"),
            ("dbinstance".into(), Some(Kind::Id))
        );
        assert_eq!(split("grid"), ("grid".into(), None));
        assert_eq!(split("Policies"), ("policy".into(), None));
    }

    #[test]
    fn generic_names_are_recognised() {
        for name in [
            "Id",
            "Name",
            "name",
            "Arn",
            "ResourceArn",
            "NextToken",
            "Status",
        ] {
            assert!(is_generic(name), "{name}");
        }
        // A list goes on with the first two. WAF wants the last one back before a change.
        for (name, is_page) in [("NextToken", true), ("Marker", true), ("LockToken", false)] {
            assert_eq!(is_token(name), is_page, "{name}");
        }
        for name in ["VpcId", "KeyId", "cluster", "RoleName"] {
            assert!(!is_generic(name), "{name}");
        }
    }

    #[test]
    fn generic_types_are_recognised() {
        for name in [
            "String",
            "arnType",
            "NonEmptyString",
            "Integer",
            "ResourceArn",
        ] {
            assert!(is_generic_type(name), "{name}");
        }
        for name in ["roleNameType", "VpcId", "KeyIdType"] {
            assert!(!is_generic_type(name), "{name}");
        }
    }

    #[test]
    fn calls_have_a_subject() {
        assert_eq!(subject("ListClusters"), ("cluster".into(), true));
        assert_eq!(subject("GetUser"), ("user".into(), false));
        assert_eq!(subject("DescribeAddresses"), ("address".into(), true));
    }
}
