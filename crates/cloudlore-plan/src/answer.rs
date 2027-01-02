//! What an answer looks like once cloudlore has parsed it, worked out from the model.
//!
//! Names are the ones on the wire, and lists add no level. In rule files, paths look like
//! `reservationSet.instancesSet.instanceId`.

use std::collections::BTreeMap;

use crate::model::{Call, Format, JSON_NAME, Model, SENSITIVE, Shape, Target, XML_NAME, short};

const PAYLOAD: &str = "smithy.api#httpPayload";
/// Fields that are sent outside the body, or that the XML parser drops.
const NOT_IN_BODY: [&str; 4] = [
    "smithy.api#httpHeader",
    "smithy.api#httpPrefixHeaders",
    "smithy.api#httpResponseCode",
    "smithy.api#xmlAttribute",
];
/// A list without an element around it. Its items repeat instead.
pub const XML_FLATTENED: &str = "smithy.api#xmlFlattened";
/// What items are called when the model does not say it.
pub const DEFAULT_ITEM: &str = "member";
/// Any number of steps, also none.
pub const ANY_DEPTH: &str = "**";
/// The answer is a single text without a name, which cloudlore cannot read.
const UNWRAPPED: &str = "aws.customizations#s3UnwrappedXmlOutput";

/// Somewhere in an answer. Lists have been entered already.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place<'a> {
    /// A type of the model that is not a list
    Type(&'a str),
    /// One `entry` of this map, in XML
    Entry(&'a str),
    /// A map in XML that the plan names, so the parser makes an object of it
    Map(&'a str),
    /// A list in XML whose items have a name that the parser does not expect. It keeps that name.
    Items(&'a str),
    /// Text that holds JSON. The model does not say what is in it.
    Free,
}

pub struct Child<'a> {
    /// `*` for the values of a map with free keys
    pub name: String,
    pub place: Place<'a>,
    /// The member in the model. Nothing for a body that is JSON as a whole.
    pub member: Option<&'a Target>,
}

/// The answer of one call, read the way its plan entry says.
pub struct Answer<'a> {
    model: &'a Model,
    call: &'a Call,
    json: Vec<Vec<&'a str>>,
    json_body: Option<&'a str>,
    /// What the items of a list are called in XML, from the plan
    lists: &'a BTreeMap<String, String>,
    /// Which elements the parser reads as maps in XML, from the plan
    maps: &'a [String],
}

impl<'a> Answer<'a> {
    pub fn new(
        model: &'a Model,
        call: &'a Call,
        json: impl IntoIterator<Item = &'a str>,
        json_body: Option<&'a str>,
        lists: &'a BTreeMap<String, String>,
    ) -> Self {
        Self {
            model,
            call,
            json: json
                .into_iter()
                .map(|path| path.split('.').collect())
                .collect(),
            json_body,
            lists,
            maps: &[],
        }
    }

    pub fn with_maps(self, maps: &'a [String]) -> Self {
        Self { maps, ..self }
    }

    /// Everything a path can lead to. The error says which step leads nowhere.
    pub fn find(&self, path: &str) -> Result<Vec<Place<'a>>, String> {
        let mut places = Vec::new();
        let mut walked = Vec::new();
        for step in path.split('.') {
            let (name, filter) = split_filter(step)
                .ok_or_else(|| format!("`{step}` is not a name, `*` or `name[key=value]`"))?;
            if name == ANY_DEPTH {
                if walked.is_empty() {
                    return Err("`**` has to come after a name".to_string());
                }
                places = self.with_all_inside(places);
                walked.push(name);
                if let Some((key, value)) = filter {
                    places.retain(|place| self.can_match(*place, key, value));
                    if places.is_empty() {
                        return Err(format!("nothing can match `{step}`"));
                    }
                }
                continue;
            }
            let mut next = Vec::new();
            if walked.is_empty() {
                add_matches(&mut next, self.top(), name);
            }
            // At any depth, there is often a place that takes every name. That says nothing about this one.
            let only_named = walked.last() == Some(&ANY_DEPTH) && name != "*";
            for place in places {
                match place {
                    Place::Free if only_named => {}
                    Place::Free => next.push(Place::Free),
                    _ => {
                        let mut children = self.children(place);
                        children.retain(|child| !only_named || child.name != "*");
                        add_matches(&mut next, children, name);
                    }
                }
            }
            if next.is_empty() {
                return Err(match walked.join(".") {
                    parent if parent.is_empty() => format!("the answer has no `{name}`"),
                    parent => format!("`{parent}` has no `{name}`"),
                });
            }
            walked.push(name);
            if self.is_json(&walked) {
                next = vec![Place::Free];
            }
            if let Some((key, value)) = filter {
                next.retain(|place| self.can_match(*place, key, value));
                if next.is_empty() {
                    return Err(format!("nothing can match `{step}`"));
                }
            }
            places = next;
        }
        Ok(places)
    }

    /// The places and everything in them, each of them once. So a type inside itself does no harm.
    fn with_all_inside(&self, places: Vec<Place<'a>>) -> Vec<Place<'a>> {
        let mut found: Vec<Place<'a>> = Vec::new();
        let mut open = places;
        while let Some(place) = open.pop() {
            if !found.contains(&place) {
                found.push(place);
                open.extend(self.children(place).into_iter().map(|child| child.place));
            }
        }
        found
    }

    /// True if a type can have another one of itself inside, such as a condition in a condition.
    pub fn is_inside_itself(&self, place: Place<'a>) -> bool {
        let children = self.children(place).into_iter().map(|child| child.place);
        let is_type = matches!(place, Place::Type(_));
        is_type && self.with_all_inside(children.collect()).contains(&place)
    }

    /// True for a place that holds a text. cloudlore ignores numbers where it needs a name.
    pub fn is_text(&self, place: Place<'_>) -> bool {
        match place {
            Place::Free => true,
            Place::Type(id) => match self.kind(id) {
                "string" | "enum" => true,
                "structure" | "union" | "map" => false,
                _ => self.model.format.is_xml(),
            },
            Place::Entry(_) | Place::Map(_) | Place::Items(_) => false,
        }
    }

    /// True for a map, and for an item with a key and a value.
    pub fn is_tag(&self, place: Place<'a>) -> bool {
        let is_map = matches!(place, Place::Type(id) if self.kind(id) == "map");
        let names: Vec<String> = self
            .children(place)
            .iter()
            .map(|child| child.name.to_lowercase())
            .collect();
        let has = |own: [&str; 2]| names.iter().any(|name| own.contains(&name.as_str()));
        is_map
            || matches!(place, Place::Free | Place::Map(_) | Place::Entry(_))
            || has(["key", "tagkey"]) && has(["value", "tagvalue"])
    }

    /// True for a text that is not a choice, a number or a date.
    pub fn is_free_text(&self, place: Place<'_>) -> bool {
        matches!(place, Place::Type(id) if self.kind(id) == "string")
    }

    /// Shows every field of the answer to `visit`, with the path of its parent. Goes deeper as
    /// long as `visit` returns true. A type inside itself is only entered once.
    pub fn walk(&self, visit: &mut dyn FnMut(&[String], &Child<'a>) -> bool) {
        self.walk_all(self.top(), &mut Vec::new(), &mut Vec::new(), visit);
    }

    fn walk_all(
        &self,
        children: Vec<Child<'a>>,
        path: &mut Vec<String>,
        open: &mut Vec<Place<'a>>,
        visit: &mut dyn FnMut(&[String], &Child<'a>) -> bool,
    ) {
        for child in children {
            let deeper = visit(path, &child);
            path.push(child.name);
            let steps: Vec<&str> = path.iter().map(String::as_str).collect();
            if deeper && !self.is_json(&steps) && !open.contains(&child.place) {
                open.push(child.place);
                self.walk_all(self.children(child.place), path, open, visit);
                open.pop();
            }
            path.pop();
        }
    }

    /// True if AWS marks a field, the items of its list or the keys of its map as sensitive.
    pub fn is_sensitive(&self, member: &Target) -> bool {
        let mut member = member;
        loop {
            let shape = self.model.shapes.get(&member.target);
            if member.traits.contains_key(SENSITIVE)
                || shape.is_some_and(|shape| shape.traits.contains_key(SENSITIVE))
            {
                return true;
            }
            if let Some(key) = shape.and_then(|shape| shape.key.as_ref()) {
                return self.is_sensitive(key);
            }
            match shape.and_then(|shape| shape.member.as_ref()) {
                Some(items) => member = items,
                None => return false,
            }
        }
    }

    /// The member that is the whole body, if there is one.
    pub fn payload(&self) -> Option<(&'a str, &'a Target)> {
        let output = self.model.shapes.get(self.call.output.as_ref()?)?;
        output
            .members
            .iter()
            .find(|(_, member)| member.traits.contains_key(PAYLOAD))
            .map(|(name, member)| (name.as_str(), member))
    }

    /// The name that a field at the top of the answer has on the wire.
    pub fn wire_name(&self, name: &str) -> String {
        self.call
            .output
            .as_ref()
            .and_then(|output| self.model.shapes.get(output)?.members.get(name))
            .and_then(|member| self.own_name(member))
            .unwrap_or(name)
            .to_string()
    }

    fn top(&self) -> Vec<Child<'a>> {
        if let Some(name) = self.json_body {
            return vec![Child {
                name: name.to_string(),
                place: Place::Free,
                member: self.payload().map(|(_, member)| member),
            }];
        }
        if self.call.unwrapped {
            return Vec::new();
        }
        if let Some((name, member)) = self.payload() {
            return self.children(self.enter(name, member));
        }
        match &self.call.output {
            Some(output) => self.children(Place::Type(output)),
            None => Vec::new(),
        }
    }

    fn children(&self, place: Place<'a>) -> Vec<Child<'a>> {
        match place {
            Place::Free => Vec::new(),
            Place::Items(id) => self
                .items(id)
                .map(|items| self.child(DEFAULT_ITEM, items))
                .into_iter()
                .collect(),
            Place::Entry(id) => match self.model.shapes.get(id) {
                Some(map) => [("key", &map.key), ("value", &map.value)]
                    .into_iter()
                    .filter_map(|(name, member)| Some(self.child(name, member.as_ref()?)))
                    .collect(),
                None => Vec::new(),
            },
            Place::Map(id) => match self.model.shapes.get(id) {
                Some(map) => self.key_children(map),
                None => Vec::new(),
            },
            Place::Type(id) => match self.model.shapes.get(id) {
                Some(shape) if matches!(shape.kind.as_str(), "structure" | "union") => shape
                    .members
                    .iter()
                    .filter(|(_, member)| {
                        !NOT_IN_BODY
                            .iter()
                            .any(|name| member.traits.contains_key(*name))
                    })
                    .map(|(name, member)| self.child(name, member))
                    .collect(),
                Some(shape) if shape.kind == "map" => self.map_children(id, shape),
                _ => Vec::new(),
            },
        }
    }

    fn map_children(&self, id: &'a str, map: &'a Shape) -> Vec<Child<'a>> {
        let Some(value) = &map.value else {
            return Vec::new();
        };
        if self.model.format.is_xml() {
            return vec![Child {
                name: "entry".to_string(),
                place: Place::Entry(id),
                member: Some(value),
            }];
        }
        self.key_children(map)
    }

    /// The values of a map, named by their key.
    fn key_children(&self, map: &'a Shape) -> Vec<Child<'a>> {
        let Some(value) = &map.value else {
            return Vec::new();
        };
        // With a fixed set of keys, a misspelled one can be found.
        let mut keys = map
            .key
            .as_ref()
            .and_then(|key| self.model.shapes.get(&key.target))
            .map(choices)
            .unwrap_or_default();
        if keys.is_empty() {
            keys.push("*");
        }
        keys.into_iter()
            .map(|key| Child {
                name: key.to_string(),
                place: self.enter(key, value),
                member: Some(value),
            })
            .collect()
    }

    /// The name on the wire, if the model gives one that differs. AWS JSON ignores `jsonName`.
    fn own_name(&self, member: &'a Target) -> Option<&'a str> {
        match self.model.format {
            format if format.is_xml() => xml_name(member),
            Format::RestJson => member.traits.get(JSON_NAME)?.as_str(),
            _ => None,
        }
    }

    fn child(&self, name: &str, member: &'a Target) -> Child<'a> {
        let name = self.own_name(member).unwrap_or(name);
        Child {
            name: name.to_string(),
            place: self.enter(name, member),
            member: Some(member),
        }
    }

    fn enter(&self, name: &str, member: &'a Target) -> Place<'a> {
        let mut id = member.target.as_str();
        let mut name = name;
        // Without an element around the list, there is nothing to unwrap.
        let mut wrapped = !member.traits.contains_key(XML_FLATTENED);
        while let Some(items) = self.items(id) {
            let item = xml_name(items).unwrap_or(DEFAULT_ITEM);
            if self.model.format.is_xml() && wrapped && item != self.expected_item(name) {
                return Place::Items(id);
            }
            (id, name, wrapped) = (&items.target, item, true);
        }
        match self.kind(id) {
            "document" => Place::Free,
            "map" if self.maps.iter().any(|map| map == name) => Place::Map(id),
            _ => Place::Type(id),
        }
    }

    /// What the parser takes for the items of this list. Other names stay in the answer.
    fn expected_item(&self, list: &str) -> &str {
        match self.model.format {
            Format::Ec2Query => "item",
            _ => self.lists.get(list).map_or(DEFAULT_ITEM, String::as_str),
        }
    }

    /// The items of a list, or nothing if it is not a list.
    pub fn items(&self, id: &str) -> Option<&'a Target> {
        self.model.shapes.get(id)?.member.as_ref()
    }

    /// Such as `structure`. Also for Smithy's built-in types, which the model does not define.
    fn kind(&self, id: &'a str) -> &'a str {
        match self.model.shapes.get(id) {
            Some(shape) => &shape.kind,
            None => match short(id) {
                "String" => "string",
                "Boolean" | "PrimitiveBoolean" => "boolean",
                "Document" => "document",
                other => other,
            },
        }
    }

    fn is_json(&self, walked: &[&str]) -> bool {
        self.json.iter().any(|path| same_path(path, walked))
    }

    /// Whether an item can have this value in this field.
    fn can_match(&self, place: Place<'a>, key: &str, value: &str) -> bool {
        place == Place::Free
            || self
                .children(place)
                .iter()
                .filter(|child| child.name == key)
                .any(|child| match child.place {
                    Place::Free => true,
                    Place::Type(id) => match self.kind(id) {
                        "boolean" => matches!(value, "true" | "false"),
                        "enum" => self
                            .model
                            .shapes
                            .get(id)
                            .is_some_and(|shape| choices(shape).contains(&value)),
                        _ => self.is_text(child.place),
                    },
                    Place::Entry(_) | Place::Map(_) | Place::Items(_) => false,
                })
    }
}

fn add_matches<'a>(places: &mut Vec<Place<'a>>, children: Vec<Child<'a>>, name: &str) {
    for child in children {
        if same_step(&child.name, name) && !places.contains(&child.place) {
            places.push(child.place);
        }
    }
}

/// `*` matches every name.
pub fn same_step(a: &str, b: &str) -> bool {
    a == b || a == "*" || b == "*"
}

pub fn same_path(a: &[&str], b: &[&str]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same_step(a, b))
}

/// The name of a step, and the key and value of its filter.
type Step<'p> = (&'p str, Option<(&'p str, &'p str)>);

/// Splits `Statement[Effect=Allow]`. Nothing if it is written in another way.
pub fn split_filter(step: &str) -> Option<Step<'_>> {
    let (name, filter) = match step.split_once('[') {
        None => (step, None),
        Some((name, filter)) => (name, Some(filter.strip_suffix(']')?.split_once('=')?)),
    };
    let valid = !name.is_empty() && !name.contains(']');
    valid.then_some((name, filter))
}

pub fn xml_name(member: &Target) -> Option<&str> {
    member.traits.get(XML_NAME)?.as_str()
}

/// The values of an enum. Empty for other types.
fn choices(shape: &Shape) -> Vec<&str> {
    if shape.kind != "enum" {
        return Vec::new();
    }
    shape
        .members
        .iter()
        .map(|(name, member)| {
            member
                .traits
                .get("smithy.api#enumValue")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(name)
        })
        .collect()
}

pub fn is_unwrapped(call: &Shape) -> bool {
    call.traits.contains_key(UNWRAPPED)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::from_json;
    use serde_json::{Value, json};

    /// One call, `GetIt`, that returns the members of `x#Out`.
    fn model(protocol: &str, members: &Value) -> Model {
        from_json(
            "x",
            json!({"shapes": {
                "x#Svc": {"type": "service", "traits": {format!("aws.protocols#{protocol}"): {}}},
                "x#GetIt": {"type": "operation", "output": {"target": "x#Out"}},
                "x#Out": {"type": "structure", "members": members},
                "x#Text": {"type": "string"},
                "x#Number": {"type": "integer"},
                "x#On": {"type": "boolean"},
                "x#Things": {"type": "list", "member": {"target": "x#Thing",
                    "traits": {"smithy.api#xmlName": "item"}}},
                "x#Odd": {"type": "list", "member": {"target": "x#Text",
                    "traits": {"smithy.api#xmlName": "groupId"}}},
                "x#Thing": {"type": "structure", "members": {
                    "Id": {"target": "x#Text", "traits": {"smithy.api#xmlName": "thingId"}},
                    "Main": {"target": "x#On"},
                    "Size": {"target": "x#Number"},
                    "State": {"target": "x#State"},
                    "Inner": {"target": "x#Thing"}
                }},
                "x#Box": {"type": "structure", "members": {
                    "Free": {"target": "x#Free"}, "Things": {"target": "x#Things"}}},
                "x#State": {"type": "enum", "members": {"ON": {"target": "smithy.api#Unit",
                    "traits": {"smithy.api#enumValue": "on"}}}},
                "x#Free": {"type": "map",
                    "key": {"target": "x#Text"}, "value": {"target": "x#Text"}},
                "x#Fixed": {"type": "map",
                    "key": {"target": "x#State"}, "value": {"target": "x#Text"}}
            }}),
        )
    }

    const NO_LISTS: &BTreeMap<String, String> = &BTreeMap::new();

    fn works(model: &Model, json: &[&str], path: &str) -> Result<(), String> {
        let answer = Answer::new(model, &model.calls[0], json.iter().copied(), None, NO_LISTS);
        answer.find(path).map(|_| ())
    }

    #[test]
    fn two_stars_lead_into_a_type_inside_itself() {
        let members = json!({"Things": {"target": "x#Things"}});
        let json = model("awsJson1_1", &members);
        assert_eq!(works(&json, &[], "Things.**.Id"), Ok(()));
        assert_eq!(works(&json, &[], "Things.**.Inner.Inner.Id"), Ok(()));
        assert_eq!(
            works(&json, &[], "Things.**.Name"),
            Err("`Things.**` has no `Name`".into())
        );
        assert!(works(&json, &[], "**.Id").is_err());
        assert_eq!(works(&json, &[], "Things.**[State=on].Id"), Ok(()));
        assert!(works(&json, &[], "Things.**[State=off].Id").is_err());
    }

    /// A map takes any key, so a misspelled name in a rule that hides would look fine.
    #[test]
    fn after_two_stars_a_key_of_a_map_is_no_match() {
        let model = model("awsJson1_1", &json!({"Box": {"target": "x#Box"}}));
        for path in ["Box.**.Id", "Box.**.Free.anything", "Box.**.*"] {
            assert_eq!(works(&model, &[], path), Ok(()), "{path}");
        }
        assert_eq!(
            works(&model, &[], "Box.**.Idd"),
            Err("`Box.**` has no `Idd`".into())
        );
        assert!(works(&model, &[], "Box.**[Idd=on].Id").is_err());
    }

    #[test]
    fn json_uses_member_names_and_xml_uses_xml_names() {
        let members = json!({"Things": {"target": "x#Things",
            "traits": {"smithy.api#xmlName": "thingSet"}}});
        let json = model("awsJson1_1", &members);
        assert_eq!(works(&json, &[], "Things.Id"), Ok(()));
        assert_eq!(
            works(&json, &[], "thingSet.thingId"),
            Err("the answer has no `thingSet`".into())
        );
        let xml = model("ec2Query", &members);
        assert_eq!(works(&xml, &[], "thingSet.thingId"), Ok(()));
        assert_eq!(
            works(&xml, &[], "thingSet.Inner.Id"),
            Err("`thingSet.Inner` has no `Id`".into())
        );
    }

    #[test]
    fn maps_take_any_key_unless_the_model_lists_them() {
        let model = model(
            "awsJson1_1",
            &json!({"Free": {"target": "x#Free"}, "Fixed": {"target": "x#Fixed"}}),
        );
        for path in ["Free.anything", "Free.*", "Fixed.on", "Fixed.*", "*.on"] {
            assert_eq!(works(&model, &[], path), Ok(()), "{path}");
        }
        assert!(works(&model, &[], "Fixed.off").is_err());
        assert!(works(&model, &[], "Free.anything.more").is_err());
    }

    #[test]
    fn maps_in_xml_have_entries() {
        let model = model("awsQuery", &json!({"Free": {"target": "x#Free"}}));
        assert_eq!(works(&model, &[], "Free.entry.key"), Ok(()));
        assert!(works(&model, &[], "Free.key").is_err());
    }

    #[test]
    fn filters_must_be_able_to_match() {
        let model = model("awsJson1_1", &json!({"Things": {"target": "x#Things"}}));
        for path in [
            "Things[Id=x].Id",
            "Things[Main=true].Id",
            "Things[State=on]",
        ] {
            assert_eq!(works(&model, &[], path), Ok(()), "{path}");
        }
        for path in [
            "Things[Gone=x].Id",
            "Things[Main=yes].Id",
            "Things[State=off]",
            "Things[Size=1]",
            "Things[Inner=x]",
            "Things[Id=a.b].Id",
            "Things[Id].Id",
            "Things..Id",
        ] {
            assert!(works(&model, &[], path).is_err(), "{path}");
        }
    }

    #[test]
    fn below_json_everything_is_allowed() {
        let model = model("awsJson1_1", &json!({"Doc": {"target": "x#Text"}}));
        assert_eq!(
            works(&model, &["Doc"], "Doc.Statement[Effect=Allow].A"),
            Ok(())
        );
        assert!(works(&model, &[], "Doc.Statement").is_err());
        // Also there, a filter with a dot in it never matches.
        assert!(works(&model, &["Doc"], "Doc.Statement[Sid=a.b].A").is_err());
    }

    #[test]
    fn a_payload_adds_no_level_and_headers_are_not_in_the_answer() {
        let model = model(
            "restXml",
            &json!({
                "Thing": {"target": "x#Thing", "traits": {"smithy.api#httpPayload": {}}},
                "Owner": {"target": "x#Text", "traits": {"smithy.api#httpHeader": "x"}}
            }),
        );
        assert_eq!(works(&model, &[], "thingId"), Ok(()));
        assert!(works(&model, &[], "Thing.thingId").is_err());
        assert!(works(&model, &[], "Owner").is_err());
    }

    #[test]
    fn a_json_body_is_free_below_its_name() {
        let model = model(
            "restXml",
            &json!({"Policy": {"target": "x#Text", "traits": {"smithy.api#httpPayload": {}}}}),
        );
        let answer = Answer::new(&model, &model.calls[0], [], Some("Policy"), NO_LISTS);
        assert_eq!(answer.find("Policy.Statement"), Ok(vec![Place::Free]));
        assert!(answer.find("Statement").is_err());
    }

    #[test]
    fn lists_with_unexpected_item_names_add_a_level() {
        let members = json!({"groupSet": {"target": "x#Odd"}});
        let known = BTreeMap::from([("groupSet".to_string(), "groupId".to_string())]);
        // EC2 always expects `item`. For the others, the plan can say it.
        for (protocol, lists, level) in [
            ("ec2Query", NO_LISTS, true),
            ("awsQuery", NO_LISTS, true),
            ("awsQuery", &known, false),
            ("awsJson1_1", NO_LISTS, false),
        ] {
            let model = model(protocol, &members);
            let answer = Answer::new(&model, &model.calls[0], [], None, lists);
            assert_eq!(answer.find("groupSet.groupId").is_ok(), level, "{protocol}");
            let list = answer.find("groupSet").unwrap()[0];
            assert_eq!(answer.is_text(list), !level, "{protocol}");
        }
    }

    #[test]
    fn flattened_lists_never_add_a_level() {
        let flat = json!({"Odd": {"target": "x#Odd", "traits": {
            "smithy.api#xmlName": "One", "smithy.api#xmlFlattened": {}}}});
        let model = model("restXml", &flat);
        let answer = Answer::new(&model, &model.calls[0], [], None, NO_LISTS);
        assert!(answer.is_text(answer.find("One").unwrap()[0]));
    }

    #[test]
    fn only_json_has_values_that_are_not_text() {
        for (protocol, expected) in [("awsJson1_1", false), ("awsQuery", true)] {
            let model = model(protocol, &json!({"Size": {"target": "x#Number"}}));
            let answer = Answer::new(&model, &model.calls[0], [], None, NO_LISTS);
            assert_eq!(answer.is_text(answer.find("Size").unwrap()[0]), expected);
        }
    }
}
