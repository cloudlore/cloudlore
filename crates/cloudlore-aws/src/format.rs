//! Writing requests and reading responses in AWS's API formats.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use quick_xml::XmlVersion;
use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::Event;
use quick_xml::reader::Reader;
use serde_json::{Map, Value};

use crate::rules::{Call, Protocol};

/// Real answers are far flatter. Dropping a `Value` recurses, so a very deep one could crash us.
const MAX_XML_DEPTH: usize = 100;

pub(crate) struct Request<'a> {
    pub(crate) method: &'static str,
    /// Percent-encoded path and query. Starts with "/".
    pub(crate) path: String,
    pub(crate) headers: Vec<(&'a str, String)>,
    /// Empty for GET.
    pub(crate) body: String,
}

/// The plan does not fit the call, for example a path input is missing.
#[derive(Debug)]
pub(crate) struct BadInput;

/// The response could not be understood. It carries no details, because they could hold secrets.
#[derive(Debug)]
pub(crate) struct Unreadable;

/// `http` is the route for REST services, such as `GET /2015-03-31/functions/{FunctionName}/policy`.
/// The other formats have no route, so giving one is an error.
pub(crate) fn request(
    protocol: &Protocol,
    call: &str,
    http: Option<&str>,
    input: &Map<String, Value>,
) -> Result<Request<'static>, BadInput> {
    let (headers, body) = match (protocol, http) {
        (Protocol::RestJson | Protocol::RestXml { .. }, Some(route)) => {
            return Ok(Request {
                method: "GET",
                path: rest_path(route, input)?,
                // Without this, API Gateway answers in another shape.
                headers: match protocol {
                    Protocol::RestJson => vec![("accept", "application/json".to_owned())],
                    _ => Vec::new(),
                },
                body: String::new(),
            });
        }
        (Protocol::AwsJson { version, target }, None) => (
            vec![
                ("content-type", format!("application/x-amz-json-{version}")),
                ("x-amz-target", format!("{target}.{call}")),
            ],
            Value::Object(input.clone()).to_string(),
        ),
        (Protocol::AwsQuery { version, .. } | Protocol::Ec2Query { version }, None) => {
            // EC2 numbers the items of a list directly. The others put `member` in between.
            let list = match protocol {
                Protocol::Ec2Query { .. } => "",
                _ => ".member",
            };
            (
                vec![(
                    "content-type",
                    "application/x-www-form-urlencoded; charset=utf-8".to_owned(),
                )],
                query_body(call, version, list, input)?,
            )
        }
        _ => return Err(BadInput),
    };
    Ok(Request {
        method: "POST",
        path: "/".to_owned(),
        headers,
        body,
    })
}

fn query_body(
    call: &str,
    version: &str,
    list: &str,
    input: &Map<String, Value>,
) -> Result<String, BadInput> {
    let mut pairs = vec![
        ("Action".to_owned(), call.to_owned()),
        ("Version".to_owned(), version.to_owned()),
    ];
    for (name, value) in input {
        // A second Action could turn an approved read call into another call.
        if name.eq_ignore_ascii_case("Action") || name.eq_ignore_ascii_case("Version") {
            return Err(BadInput);
        }
        add_input(&mut pairs, name.clone(), list, value)?;
    }
    Ok(encode_pairs(&pairs))
}

/// Objects are written as structures. AWS writes maps in another way, which no call needs yet.
fn add_input(
    pairs: &mut Vec<(String, String)>,
    name: String,
    list: &str,
    value: &Value,
) -> Result<(), BadInput> {
    match value {
        Value::Array(items) if !items.is_empty() => {
            for (index, item) in items.iter().enumerate() {
                add_input(pairs, format!("{name}{list}.{}", index + 1), list, item)?;
            }
        }
        Value::Object(fields) if !fields.is_empty() => {
            for (field, value) in fields {
                add_input(pairs, format!("{name}.{field}"), list, value)?;
            }
        }
        // Leaving out an empty list could widen the question, so `plain` refuses it.
        _ => pairs.push((name, plain(value)?)),
    }
    Ok(())
}

/// Fills in the route and puts the other inputs in the query string.
/// Only GET is accepted, because cloudlore must never write.
fn rest_path(route: &str, input: &Map<String, Value>) -> Result<String, BadInput> {
    let route = route.strip_prefix("GET /").ok_or(BadInput)?;
    // S3 says in the query what is asked for, such as `/{Bucket}?policy`.
    let (route, question) = match route.split_once('?') {
        Some((route, question)) => (route, Some(question)),
        None => (route, None),
    };
    let mut rest: BTreeMap<&String, &Value> = input.iter().collect();
    let mut path = String::new();
    let mut parts = route.split('/').peekable();
    // Each part is handled once, so braces inside an input are never filled in.
    while let Some(part) = parts.next() {
        path.push('/');
        if let Some(name) = part.strip_prefix('{').and_then(|p| p.strip_suffix('}')) {
            let value = plain(rest.remove(&name.to_owned()).ok_or(BadInput)?)?;
            if matches!(value.as_str(), "" | "." | "..") {
                return Err(BadInput);
            }
            path.push_str(&encode(&value));
        } else {
            // Only the last part may be empty: some routes end with "/".
            let empty = part.is_empty() && parts.peek().is_some();
            if empty || matches!(part, "." | "..") || !part.bytes().all(is_unreserved) {
                return Err(BadInput);
            }
            path.push_str(part);
        }
    }
    let mut pairs = Vec::new();
    for (name, value) in rest {
        match value {
            Value::Array(items) if !items.is_empty() => {
                for item in items {
                    pairs.push((name.clone(), plain(item)?));
                }
            }
            _ => pairs.push((name.clone(), plain(value)?)),
        }
    }
    if let Some(question) = question {
        // Another question in the inputs could turn this into another call.
        let plain = !question.is_empty() && question.bytes().all(is_unreserved);
        if !plain || !pairs.is_empty() {
            return Err(BadInput);
        }
        path.push('?');
        path.push_str(question);
    } else if !pairs.is_empty() {
        path.push('?');
        path.push_str(&encode_pairs(&pairs));
    }
    Ok(path)
}

/// The text of a single value. Null, lists and objects are refused.
fn plain(value: &Value) -> Result<String, BadInput> {
    match value {
        Value::String(text) => Ok(text.clone()),
        Value::Number(number) => Ok(number.to_string()),
        Value::Bool(value) => Ok(value.to_string()),
        Value::Null | Value::Array(_) | Value::Object(_) => Err(BadInput),
    }
}

fn encode_pairs(pairs: &[(String, String)]) -> String {
    let pairs: Vec<String> = pairs
        .iter()
        .map(|(name, value)| format!("{}={}", encode(name), encode(value)))
        .collect();
    pairs.join("&")
}

/// Percent-encodes everything except the unreserved characters of RFC 3986.
fn encode(text: &str) -> String {
    let mut encoded = String::with_capacity(text.len());
    for byte in text.bytes() {
        if is_unreserved(byte) {
            encoded.push(char::from(byte));
        } else {
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// Values in XML are always strings. See `xml` for how lists and empty elements look.
pub(crate) fn response(protocol: &Protocol, call: &Call, body: &[u8]) -> Result<Value, Unreadable> {
    if let Some(name) = &call.json_body {
        let value: Value = serde_json::from_slice(body).map_err(|_| Unreadable)?;
        if !value.is_object() {
            return Err(Unreadable);
        }
        return Ok(Value::Object(Map::from_iter([(name.clone(), value)])));
    }
    match protocol {
        Protocol::RestJson | Protocol::RestXml { .. }
            if body.is_empty() && call.lists.is_empty() =>
        {
            Ok(Value::Object(Map::new()))
        }
        Protocol::AwsJson { .. } | Protocol::RestJson => match serde_json::from_slice(body) {
            Ok(value @ Value::Object(_)) if !is_error(&value) => Ok(value),
            _ => Err(Unreadable),
        },
        Protocol::AwsQuery { .. } => xml(body, protocol)?
            .get_mut(format!("{}Response", call.name))
            .and_then(|response| response.get_mut(format!("{}Result", call.name)))
            .map(Value::take)
            .ok_or(Unreadable),
        Protocol::Ec2Query { .. } => xml(body, protocol)?
            .get_mut(format!("{}Response", call.name))
            .map(Value::take)
            .filter(Value::is_object)
            .ok_or(Unreadable),
        Protocol::RestXml { .. } => match xml(body, protocol)? {
            // The name of the outermost element says nothing that the call does not.
            Value::Object(root) if root.len() == 1 => match root.into_iter().next() {
                // S3 can say that it worked, and then find a problem.
                Some((name, _)) if name == "Error" => Err(Unreadable),
                // The page of a proxy, such as one to sign in.
                Some((name, _)) if name.eq_ignore_ascii_case("html") => Err(Unreadable),
                Some((_, value @ Value::Object(_))) => Ok(value),
                // Nothing is set.
                Some((_, Value::String(text))) if text.trim().is_empty() => {
                    Ok(Value::Object(Map::new()))
                }
                _ => Err(Unreadable),
            },
            _ => Err(Unreadable),
        },
    }
}

/// The error code, such as `AccessDenied`. Never the message, which can quote user data.
/// `error_type` is the `x-amzn-errortype` response header, which only the JSON formats use.
pub(crate) fn error_code(
    protocol: &Protocol,
    error_type: Option<&str>,
    body: &[u8],
) -> Option<String> {
    match protocol {
        // AWS's protocol allows all three places.
        Protocol::AwsJson { .. } => body_code(body).or_else(|| error_type.and_then(json_code)),
        Protocol::AwsQuery { .. } | Protocol::Ec2Query { .. } | Protocol::RestXml { .. } => {
            let value = xml(body, protocol).ok()?;
            [
                "/ErrorResponse/Error/Code",
                "/Response/Errors/Error/Code",
                "/Error/Code",
            ]
            .iter()
            .find_map(|path| valid_code(value.pointer(path)?.as_str()?))
        }
        Protocol::RestJson => error_type.and_then(json_code).or_else(|| body_code(body)),
    }
}

fn body_code(body: &[u8]) -> Option<String> {
    let value: Value = serde_json::from_slice(body).ok()?;
    // Not `Type`: Lambda uses it to say whose fault it was, such as "User".
    ["__type", "code"]
        .iter()
        .find_map(|field| json_code(value.get(field)?.as_str()?))
}

/// An error that came with a status that says that all is well. `__type` alone is no sign of one,
/// because AWS may also write the name of a structure there.
fn is_error(answer: &Value) -> bool {
    let name = answer.get("__type").and_then(Value::as_str);
    name.and_then(json_code)
        .is_some_and(|name| name.ends_with("Exception") || name.ends_with("Error"))
}

/// `com.amazonaws.sqs#QueueDoesNotExist:http://...` becomes `QueueDoesNotExist`.
fn json_code(text: &str) -> Option<String> {
    let name = text.split_once(':').map_or(text, |(name, _)| name);
    valid_code(name.split_once('#').map_or(name, |(_, name)| name))
}

fn valid_code(code: &str) -> Option<String> {
    let valid = !code.is_empty()
        && code.len() <= 80
        && code
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_');
    valid.then(|| code.to_owned())
}

/// An XML element that is still being read.
#[derive(Default)]
struct Element {
    name: String,
    children: BTreeMap<String, Vec<Value>>,
    text: String,
}

impl Element {
    fn add(&mut self, name: String, value: Value) {
        self.children.entry(name).or_default().push(value);
    }

    fn into_value(mut self, protocol: &Protocol) -> Value {
        // What the items of this element are called, if it is a list.
        let item = match protocol {
            Protocol::Ec2Query { .. } => Some("item"),
            Protocol::AwsQuery { lists, .. } | Protocol::RestXml { lists, .. } => {
                lists.get(&self.name).map(String::as_str).or(Some("member"))
            }
            Protocol::AwsJson { .. } | Protocol::RestJson => None,
        };
        if let Protocol::AwsQuery { maps, .. } = protocol
            && maps.contains(&self.name)
        {
            return into_map(self.children.remove("entry").unwrap_or_default());
        }
        if self.children.is_empty() {
            return match protocol {
                Protocol::AwsQuery { lists, .. } | Protocol::RestXml { lists, .. }
                    if lists.contains_key(&self.name) =>
                {
                    Value::Array(Vec::new())
                }
                _ => Value::String(self.text),
            };
        }
        if self.children.len() == 1
            && let Some(items) = item.and_then(|item| self.children.remove(item))
        {
            return Value::Array(items);
        }
        let repeated: &[String] = match protocol {
            Protocol::RestXml { repeated, .. } => repeated,
            _ => &[],
        };
        let fields = self.children.into_iter().map(|(name, mut values)| {
            if repeated.contains(&name) {
                return (name, Value::Array(values));
            }
            let value = match (values.pop(), values.is_empty()) {
                (Some(only), true) => only,
                (last, _) => {
                    values.extend(last);
                    Value::Array(values)
                }
            };
            (name, value)
        });
        Value::Object(fields.collect())
    }
}

/// Entries without a key are kept under an empty name, so that nothing is lost without a trace.
fn into_map(entries: Vec<Value>) -> Value {
    let fields = entries.into_iter().map(|mut entry| {
        let mut take = |name: &str| entry.get_mut(name).map(Value::take);
        let key = take("key").and_then(|key| key.as_str().map(str::to_owned));
        (
            key.unwrap_or_default(),
            take("value").unwrap_or(Value::Null),
        )
    });
    Value::Object(fields.collect())
}

/// Turns XML into JSON. Attributes are dropped.
///
/// - An element that only holds `member` elements becomes a list, even if there is just one. EC2
///   uses `item`, and for other names the plan says which elements are lists.
/// - Other elements that repeat become a list too, but a single one does not.
/// - An empty element becomes an empty string. XML does not say if it was a list, an object or text,
///   so callers must read "" as "nothing" where they expect a list.
fn xml(body: &[u8], protocol: &Protocol) -> Result<Value, Unreadable> {
    let text = std::str::from_utf8(body).map_err(|_| Unreadable)?;
    let mut reader = Reader::from_str(text);
    let mut open = vec![Element::default()];
    loop {
        let event = reader.read_event().map_err(|_| Unreadable)?;
        let current = open.last_mut().ok_or(Unreadable)?;
        match event {
            Event::Start(tag) => {
                if open.len() > MAX_XML_DEPTH {
                    return Err(Unreadable);
                }
                open.push(Element {
                    name: tag.local_name().as_ref().to_owned(),
                    ..Element::default()
                });
            }
            Event::Empty(tag) => {
                let name = tag.local_name().as_ref().to_owned();
                let element = Element {
                    name: name.clone(),
                    ..Element::default()
                };
                current.add(name, element.into_value(protocol));
            }
            Event::End(_) => {
                let element = open.pop().ok_or(Unreadable)?;
                let name = element.name.clone();
                let parent = open.last_mut().ok_or(Unreadable)?;
                parent.add(name, element.into_value(protocol));
            }
            Event::Text(part) => {
                let text = part.xml_content(XmlVersion::Implicit1_0);
                current.text.push_str(&text);
            }
            Event::CData(part) => {
                let text = part.xml_content(XmlVersion::Implicit1_0);
                current.text.push_str(&text);
            }
            // `&amp;` and `&#38;`
            Event::GeneralRef(part) => {
                if let Some(c) = part.resolve_char_ref().map_err(|_| Unreadable)? {
                    current.text.push(c);
                } else {
                    let text = resolve_predefined_entity(&part).ok_or(Unreadable)?;
                    current.text.push_str(text);
                }
            }
            Event::Eof => break,
            Event::Comment(_) | Event::Decl(_) | Event::PI(_) | Event::DocType(_) => {}
        }
    }
    match (open.pop(), open.is_empty()) {
        (Some(root), true) => Ok(root.into_value(protocol)),
        _ => Err(Unreadable),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn get_x() -> Call {
        Call {
            name: "GetX".into(),
            ..Call::default()
        }
    }

    fn query() -> Protocol {
        Protocol::AwsQuery {
            version: "1".into(),
            lists: BTreeMap::from([("Things".into(), "Thing".into())]),
            maps: vec!["Attributes".into()],
        }
    }

    fn json_format() -> Protocol {
        Protocol::AwsJson {
            version: "1.0".into(),
            target: "AmazonSQS".into(),
        }
    }

    #[test]
    fn reads_xml() {
        let body = b"<?xml version=\"1.0\"?><GetXResponse xmlns=\"https://x/\"><GetXResult>\
            <A>1 &lt; 2 &amp; &#51;</A><B>x</B><B>y</B><C/></GetXResult></GetXResponse>";
        assert_eq!(
            response(&query(), &get_x(), body).unwrap(),
            json!({"A": "1 < 2 & 3", "B": ["x", "y"], "C": ""})
        );
    }

    #[test]
    fn reads_maps_in_xml() {
        let read = |inside: &str| {
            let body = format!(
                "<GetXResponse><GetXResult><Attributes>{inside}</Attributes></GetXResult></GetXResponse>"
            );
            response(&query(), &get_x(), body.as_bytes()).unwrap()
        };
        let one = "<entry><key>Policy</key><value>{}</value></entry>";
        assert_eq!(read(one), json!({"Attributes": {"Policy": "{}"}}));
        let two = format!("{one}<entry><key>Owner</key><value/></entry>");
        assert_eq!(
            read(&two),
            json!({"Attributes": {"Policy": "{}", "Owner": ""}})
        );
        assert_eq!(read(""), json!({"Attributes": {}}));
    }

    #[test]
    fn refuses_what_it_cannot_read() {
        for body in [
            "",
            "<a>",
            "</a>",
            "<a></b>",
            "<a>&secret;</a>",
            "<Other/>",
            "\u{0}",
        ] {
            assert!(
                response(&query(), &get_x(), body.as_bytes()).is_err(),
                "{body}"
            );
        }
        for body in ["", "[]", "{", "null"] {
            assert!(
                response(&json_format(), &get_x(), body.as_bytes()).is_err(),
                "{body}"
            );
        }
    }

    #[test]
    fn error_codes_never_carry_messages() {
        let body = br#"{"__type":"com.amazonaws.sqs#QueueDoesNotExist","message":"CANARY"}"#;
        assert_eq!(
            error_code(&json_format(), None, body).as_deref(),
            Some("QueueDoesNotExist")
        );
        let body = b"<ErrorResponse><Error><Code>AccessDenied</Code><Message>CANARY</Message></Error></ErrorResponse>";
        assert_eq!(
            error_code(&query(), None, body).as_deref(),
            Some("AccessDenied")
        );
        let body = br#"{"__type":"not a code: CANARY"}"#;
        assert_eq!(error_code(&json_format(), None, body), None);
    }

    fn send(
        protocol: &Protocol,
        http: Option<&str>,
        input: &Value,
    ) -> Result<Request<'static>, BadInput> {
        request(protocol, "GetX", http, input.as_object().unwrap())
    }

    fn rest(route: &str, input: &Value) -> Result<String, BadInput> {
        send(&Protocol::RestJson, Some(route), input).map(|request| request.path)
    }

    #[test]
    fn writes_aws_json() {
        let request = send(&json_format(), None, &json!({"A": [1]})).unwrap();
        assert_eq!((request.method, request.path.as_str()), ("POST", "/"));
        assert_eq!(request.body, r#"{"A":[1]}"#);
        assert!(
            request
                .headers
                .contains(&("x-amz-target", "AmazonSQS.GetX".to_owned()))
        );
    }

    #[test]
    fn writes_aws_query() {
        let body = |input: &Value| send(&query(), None, input).map(|request| request.body);
        assert_eq!(body(&json!({})).unwrap(), "Action=GetX&Version=1");
        assert_eq!(
            body(&json!({
                "A": "a b&Action=DeleteUser+/:*~é",
                "B": true,
                "C": 5,
                "D": ["x", {"E": "y", "F": ["z"]}],
                "G": {"H": ""},
            }))
            .unwrap(),
            "Action=GetX&Version=1&A=a%20b%26Action%3DDeleteUser%2B%2F%3A%2A~%C3%A9&B=true&C=5\
             &D.member.1=x&D.member.2.E=y&D.member.2.F.member.1=z&G.H="
        );
        assert_eq!(
            body(&json!({"A&Action": "x"})).unwrap(),
            "Action=GetX&Version=1&A%26Action=x"
        );
        for input in [
            json!({"Action": "DeleteUser"}),
            json!({"action": "DeleteUser"}),
            json!({"Version": "2"}),
            json!({"A": null}),
            json!({"A": []}),
            json!({"A": {}}),
            json!({"A": [[]]}),
        ] {
            assert!(body(&input).is_err(), "{input}");
        }
    }

    #[test]
    fn writes_rest_paths() {
        let request = send(&Protocol::RestJson, Some("GET /a/"), &json!({})).unwrap();
        assert_eq!((request.method, request.path.as_str()), ("GET", "/a/"));
        assert!(request.body.is_empty());
        assert_eq!(request.headers, [("accept", "application/json".to_owned())]);
        assert_eq!(rest("GET /", &json!({})).unwrap(), "/");
        assert_eq!(
            rest(
                "GET /2017-03-31/tags/{Arn}",
                &json!({"Arn": "arn:aws:lambda:us-east-1:1:function:a/b"})
            )
            .unwrap(),
            "/2017-03-31/tags/arn%3Aaws%3Alambda%3Aus-east-1%3A1%3Afunction%3Aa%2Fb"
        );
        assert_eq!(
            rest(
                "GET /x/{A}/y",
                &json!({"A": "?", "C": ["2 ", "1"], "B&": true, "D": ""})
            )
            .unwrap(),
            "/x/%3F/y?B%26=true&C=2%20&C=1&D="
        );
    }

    #[test]
    fn braces_in_an_input_are_not_filled_in() {
        assert_eq!(
            rest("GET /{A}/{B}", &json!({"A": "{B}", "B": "{A}"})).unwrap(),
            "/%7BB%7D/%7BA%7D"
        );
    }

    #[test]
    fn a_path_input_cannot_change_the_path() {
        for value in [
            json!(""),
            json!("."),
            json!(".."),
            json!(null),
            json!(["a"]),
            json!({"b": "c"}),
        ] {
            assert!(
                rest("GET /x/{A}/y", &json!({"A": value})).is_err(),
                "{value}"
            );
        }
        assert_eq!(
            rest("GET /x/{A}", &json!({"A": "../%2e%2e"})).unwrap(),
            "/x/..%2F%252e%252e"
        );
    }

    #[test]
    fn refuses_routes_that_write_or_do_not_fit() {
        for route in [
            "POST /x",
            "DELETE /x/{A}",
            "PUT /x",
            "get /x",
            "GET  /x",
            "GET x",
            "GET ",
            "GET",
            "/x",
            "",
            "GET //evil.example/x",
            "GET /x/../y",
            "GET /x/{Missing}",
            "GET /x/{A}/{A}",
            "GET /x/{A+}",
            "GET /x/{}",
            "GET /x/{A",
            "GET /x/a{A}",
            "GET /x/{A}{A}",
            "GET /x?y=z",
            "GET /x#y",
            "GET /x y",
        ] {
            assert!(rest(route, &json!({"A": "a"})).is_err(), "{route}");
        }
        for input in [
            json!({"B": {"C": "d"}}),
            json!({"B": [["c"]]}),
            json!({"B": []}),
            json!({"B": null}),
        ] {
            assert!(rest("GET /x", &input).is_err(), "{input}");
        }
        assert!(send(&Protocol::RestJson, None, &json!({})).is_err());
        assert!(send(&query(), Some("GET /"), &json!({})).is_err());
        assert!(send(&json_format(), Some("GET /"), &json!({})).is_err());
    }

    #[test]
    fn member_elements_are_always_a_list() {
        let read = |inner: &str| {
            let body = format!("<GetXResponse><GetXResult>{inner}</GetXResult></GetXResponse>");
            response(&query(), &get_x(), body.as_bytes()).unwrap()
        };
        assert_eq!(read("<L>\n <member>a</member>\n</L>"), json!({"L": ["a"]}));
        assert_eq!(
            read("<L><member><A>1</A></member><member/></L>"),
            json!({"L": [{"A": "1"}, ""]})
        );
        // Lists in lists keep their shape.
        assert_eq!(
            read("<L><member><member>a</member></member></L>"),
            json!({"L": [["a"]]})
        );
        assert_eq!(
            read("<P><member>a</member></P><P><member>b</member></P>"),
            json!({"P": [["a"], ["b"]]})
        );
        assert_eq!(
            read("<L><member>a</member><Other>b</Other></L><E/><F></F>"),
            json!({"L": {"member": "a", "Other": "b"}, "E": "", "F": ""})
        );
    }

    #[test]
    fn lists_with_other_names_come_from_the_plan() {
        let read = |inner: &str| {
            let body = format!("<GetXResponse><GetXResult>{inner}</GetXResult></GetXResponse>");
            response(&query(), &get_x(), body.as_bytes()).unwrap()
        };
        for (xml, value) in [
            ("<Things><Thing>a</Thing></Things>", json!(["a"])),
            (
                "<Things><Thing>a</Thing><Thing>b</Thing></Things>",
                json!(["a", "b"]),
            ),
            ("<Things/>", json!([])),
            ("<Things>\n</Things>", json!([])),
        ] {
            assert_eq!(read(xml), json!({ "Things": value }), "{xml}");
        }
    }

    #[test]
    fn reads_and_writes_ec2() {
        let ec2 = Protocol::Ec2Query {
            version: "1".into(),
        };
        let input = json!({"Versions": ["$Latest", "$Default"]});
        assert_eq!(
            send(&ec2, None, &input).unwrap().body,
            "Action=GetX&Version=1&Versions.1=%24Latest&Versions.2=%24Default"
        );
        let body =
            b"<GetXResponse xmlns=\"x\"><requestId>1</requestId><vpcSet><item><vpcId>a</vpcId>\
            <member>b</member></item></vpcSet><tagSet/></GetXResponse>";
        assert_eq!(
            response(&ec2, &get_x(), body).unwrap(),
            json!({"requestId": "1", "vpcSet": [{"vpcId": "a", "member": "b"}], "tagSet": ""})
        );
        let body = b"<Response><Errors><Error><Code>UnauthorizedOperation</Code><Message>CANARY\
            </Message></Error></Errors><RequestID>1</RequestID></Response>";
        assert_eq!(
            error_code(&ec2, None, body).as_deref(),
            Some("UnauthorizedOperation")
        );
    }

    #[test]
    fn reads_and_writes_rest_xml() {
        let s3 = Protocol::RestXml {
            lists: BTreeMap::from([("Buckets".into(), "Bucket".into())]),
            repeated: vec!["Rule".into()],
        };
        let path =
            |route: &str, input: &Value| send(&s3, Some(route), input).map(|request| request.path);
        assert_eq!(
            path("GET /{Bucket}?policy", &json!({"Bucket": "a.b"})).unwrap(),
            "/a.b?policy"
        );
        assert_eq!(
            path("GET /", &json!({"max-buckets": 9})).unwrap(),
            "/?max-buckets=9"
        );
        // `?policy&acl` could be answered as another call.
        for input in [
            json!({"Bucket": "a", "acl": ""}),
            json!({"Bucket": "a/b", "x": 1}),
        ] {
            assert!(path("GET /{Bucket}?policy", &input).is_err());
        }
        for route in ["GET /{Bucket}?", "GET /{Bucket}?a&b", "GET /{Bucket}?a=b?c"] {
            assert!(path(route, &json!({"Bucket": "a"})).is_err(), "{route}");
        }

        let read = |xml: &str| response(&s3, &get_x(), xml.as_bytes()).map_err(|_| ());
        for (xml, value) in [
            (
                "<R><Buckets><Bucket><Name>a</Name></Bucket></Buckets></R>",
                json!({"Buckets": [{"Name": "a"}]}),
            ),
            (
                "<R><Rule><A>1</A></Rule></R>",
                json!({"Rule": [{"A": "1"}]}),
            ),
            ("<R/>", json!({})),
            ("", json!({})),
        ] {
            assert_eq!(read(xml), Ok(value), "{xml}");
        }
        assert!(read("<R>text</R>").is_err());
        let policy = Call {
            json_body: Some("Policy".into()),
            ..get_x()
        };
        assert_eq!(
            response(&s3, &policy, b"{\"a\": 1}").unwrap(),
            json!({"Policy": {"a": 1}})
        );
        for odd in ["<R/>", "null", "\"text\"", "[]", ""] {
            assert!(response(&s3, &policy, odd.as_bytes()).is_err(), "{odd}");
        }
        let body = b"<Error><Code>NoSuchBucketPolicy</Code><Message>CANARY</Message></Error>";
        assert_eq!(
            error_code(&s3, None, body).as_deref(),
            Some("NoSuchBucketPolicy")
        );
    }

    /// A proxy or a broken service can say that all is well, and then send something else.
    #[test]
    fn what_is_no_answer_is_not_taken_for_settings() {
        let s3 = Protocol::RestXml {
            lists: BTreeMap::new(),
            repeated: Vec::new(),
        };
        for page in [
            "<html><head><title>Sign in</title></head><body>CANARY</body></html>",
            "<!DOCTYPE html><HTML><BODY>CANARY</BODY></HTML>",
            "<Error><Code>InternalError</Code></Error>",
        ] {
            assert!(response(&s3, &get_x(), page.as_bytes()).is_err(), "{page}");
        }
        for protocol in [json_format(), Protocol::RestJson] {
            let read = |body: &str| response(&protocol, &get_x(), body.as_bytes());
            assert!(read(r#"{"__type": "ThrottlingException"}"#).is_err());
            assert!(read(r#"{"__type": "com.x#InternalServerError", "message": ""}"#).is_err());
            assert!(read(r#"{"__type": "com.x#Settings", "A": 1}"#).is_ok());
        }
    }

    /// The protocol allows all three.
    #[test]
    fn json_errors_are_read_from_each_place() {
        let code = |header, body: &str| error_code(&json_format(), header, body.as_bytes());
        let wanted = Some("ThrottlingException");
        assert_eq!(
            code(None, r#"{"code": "ThrottlingException"}"#).as_deref(),
            wanted
        );
        for body in ["{}", "", r#"{"code": 400}"#] {
            let header = Some("ThrottlingException:http://internal.amazon.com/");
            assert_eq!(code(header, body).as_deref(), wanted, "{body}");
        }
        let body = r#"{"__type": "com.x#ThrottlingException", "code": "Other"}"#;
        assert_eq!(code(Some("Third"), body).as_deref(), wanted);
        assert_eq!(code(Some("not a code CANARY"), "{}"), None);
    }

    #[test]
    fn refuses_deep_xml() {
        let nested = |depth: usize| {
            let (start, end) = ("<a>".repeat(depth), "</a>".repeat(depth));
            format!("<GetXResponse><GetXResult>{start}{end}</GetXResult></GetXResponse>")
        };
        let read = |depth| response(&query(), &get_x(), nested(depth).as_bytes());
        assert!(read(MAX_XML_DEPTH - 2).is_ok());
        assert!(read(MAX_XML_DEPTH - 1).is_err());
        assert!(read(1_000_000).is_err());
        assert_eq!(
            error_code(&query(), None, "<a>".repeat(1_000_000).as_bytes()),
            None
        );
    }

    #[test]
    fn reads_rest_json() {
        let read = |body: &str| response(&Protocol::RestJson, &get_x(), body.as_bytes());
        assert_eq!(read("").unwrap(), json!({}));
        assert_eq!(read(r#"{"A": 1}"#).unwrap(), json!({"A": 1}));
        let deep = format!("{{\"a\":{}", "[".repeat(1_000_000));
        for body in ["[]", "null", "{", deep.as_str()] {
            assert!(read(body).is_err());
        }
    }

    #[test]
    fn reads_rest_json_error_codes() {
        let code = |header, body: &str| error_code(&Protocol::RestJson, header, body.as_bytes());
        let body = r#"{"__type":"FromType","code":"FromCode","message":"CANARY"}"#;
        for header in [
            "FooError",
            "FooError:http://internal.amazon.com/coral/com.amazon.coral.validate/",
            "aws.protocoltests.restjson#FooError",
            "aws.protocoltests.restjson#FooError:http://internal.amazon.com/#x",
        ] {
            assert_eq!(code(Some(header), body).as_deref(), Some("FooError"));
        }
        assert_eq!(code(None, body).as_deref(), Some("FromType"));
        // A header that is not a code is ignored.
        for header in ["", ":", "not a code CANARY"] {
            assert_eq!(code(Some(header), body).as_deref(), Some("FromType"));
        }
        assert_eq!(
            code(None, r#"{"__type":1,"code":"a#FromCode:x"}"#).as_deref(),
            Some("FromCode")
        );
        for body in [
            "",
            "[]",
            r#"{"Type":"User","Message":"CANARY"}"#,
            r#"{"code":"CANARY with spaces"}"#,
            r#"{"code":404}"#,
        ] {
            assert_eq!(code(None, body), None, "{body}");
        }
        assert_eq!(code(Some(&"a".repeat(81)), ""), None);
    }
}
