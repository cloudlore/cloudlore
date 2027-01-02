//! Reads one of AWS's Smithy JSON models, and the parts of it that a call plan needs.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;
use serde_json::Value;

use crate::{Error, answer, names};

/// Model files whose name differs from the name cloudlore uses.
const OTHER_NAMES: &[(&str, &str)] = &[
    ("api-gateway", "apigateway"),
    ("application-auto-scaling", "application-autoscaling"),
    ("auto-scaling", "autoscaling"),
    ("cloudwatch-logs", "logs"),
    ("cognito-identity-provider", "cognito-idp"),
    ("elastic-load-balancing-v2", "elbv2"),
    ("eventbridge", "events"),
    ("route-53", "route53"),
    ("secrets-manager", "secretsmanager"),
];

/// Services whose permissions and ARNs start with another name than their model says.
const OTHER_PREFIXES: &[(&str, &str)] = &[("cloudwatch", "cloudwatch")];

const REQUIRED: &str = "smithy.api#required";
pub const SENSITIVE: &str = "smithy.api#sensitive";
pub const XML_NAME: &str = "smithy.api#xmlName";
pub const JSON_NAME: &str = "smithy.api#jsonName";
const PAGINATED: &str = "smithy.api#paginated";

#[derive(Debug, Deserialize)]
struct File {
    shapes: BTreeMap<String, Shape>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Target {
    pub target: String,
    #[serde(default)]
    pub traits: BTreeMap<String, Value>,
}

#[derive(Debug, Deserialize)]
pub struct Shape {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub traits: BTreeMap<String, Value>,
    #[serde(default)]
    pub members: BTreeMap<String, Target>,
    /// Of a list
    pub member: Option<Target>,
    /// Of a map
    pub key: Option<Target>,
    pub value: Option<Target>,
    /// Of an operation
    input: Option<Target>,
    output: Option<Target>,
    /// Of an operation or a service
    #[serde(default)]
    errors: Vec<Target>,
    /// Of a service
    version: Option<String>,
}

/// How requests and answers are written. It decides what fields are called.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    AwsJson,
    AwsQuery,
    Ec2Query,
    RestJson,
    RestXml,
}

impl Format {
    fn of(service: &Shape) -> Self {
        [
            ("awsQuery", Self::AwsQuery),
            ("ec2Query", Self::Ec2Query),
            ("restJson1", Self::RestJson),
            ("restXml", Self::RestXml),
        ]
        .into_iter()
        .find(|(name, _)| {
            service
                .traits
                .contains_key(&format!("aws.protocols#{name}"))
        })
        .map_or(Self::AwsJson, |(_, format)| format)
    }

    pub fn is_xml(self) -> bool {
        matches!(self, Self::AwsQuery | Self::Ec2Query | Self::RestXml)
    }

    pub fn is_rest(self) -> bool {
        matches!(self, Self::RestJson | Self::RestXml)
    }
}

#[derive(Debug)]
pub struct Model {
    pub service: String,
    pub format: Format,
    pub shapes: BTreeMap<String, Shape>,
    /// The prefix of the service's IAM actions
    pub iam_prefix: String,
    pub calls: Vec<Call>,
    pub root: Root,
}

/// What the model says about the service as a whole. A field is empty if the model does not say it.
#[derive(Debug, Default)]
pub struct Root {
    /// Such as `2014-10-31`
    pub version: Option<String>,
    /// The name of the service in the model, which the JSON formats send
    pub target: String,
    /// `1.0` or `1.1`, only for `AwsJson`
    pub json_version: Option<&'static str>,
    pub signing_name: Option<String>,
    /// Without a region in it, the service is global. Otherwise has `{region}` in it.
    pub host: Option<String>,
}

impl Root {
    fn of(id: &str, shape: &Shape) -> Self {
        let get = |key: &str| shape.traits.get(key);
        Self {
            version: shape.version.clone(),
            target: short(id).to_string(),
            json_version: [("awsJson1_0", "1.0"), ("awsJson1_1", "1.1")]
                .into_iter()
                .find(|(name, _)| get(&format!("aws.protocols#{name}")).is_some())
                .map(|(_, version)| version),
            signing_name: get("aws.auth#sigv4").and_then(|auth| text(auth, "name")),
            host: get("smithy.rules#endpointTests").and_then(host),
        }
    }
}

/// The models have tests for the address in many regions. This takes one without any options.
fn host(tests: &Value) -> Option<String> {
    let cases = tests.get("testCases")?.as_array()?;
    cases.iter().find_map(|case| {
        let params = case.get("params")?.as_object()?;
        let region = params.get("Region")?.as_str()?;
        // Not the regions of other partitions, and not `aws-global`.
        let is_usual = ["us-east-", "us-west-", "eu-west-"]
            .iter()
            .any(|start| region.starts_with(start));
        // Some tests name the service itself, which does not change the address.
        let is_plain = params
            .iter()
            .all(|(name, value)| *value == false || name == "Region" || name == "ServiceType");
        let url = case.get("expect")?.get("endpoint")?.get("url")?.as_str()?;
        let host = url.strip_prefix("https://")?;
        (is_usual && is_plain).then(|| host.replace(region, "{region}"))
    })
}

#[derive(Debug, Clone)]
pub struct Call {
    pub name: String,
    pub inputs: Vec<Input>,
    pub outputs: Vec<Field>,
    pub sensitive: Vec<String>,
    pub paging: Paging,
    /// Method and path, only for REST services
    pub http: Option<(String, String)>,
    /// The IAM action, when the model says it. Without a name of its own it is the call's name.
    pub iam_action: Option<String>,
    /// The type of the answer
    pub output: Option<String>,
    /// The answer is a bare text, without any fields
    pub unwrapped: bool,
    /// The error codes that the model lists for it. Many models list none.
    pub errors: Vec<String>,
    pub documentation: String,
}

#[derive(Debug, Clone)]
pub struct Input {
    pub name: String,
    /// What it is called in the request. Nothing if it is a header, which cloudlore cannot send.
    pub wire_name: Option<String>,
    pub required: bool,
    pub documentation: String,
    /// The type of the value, or of the items if it is a list
    pub type_name: String,
    /// False for structures, dates and anything else that cannot be an ID
    pub simple: bool,
    /// The whole type of the value, with the limits that only count here
    pub value: Target,
}

/// One value somewhere in a response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    /// Such as `Roles[].Arn`
    pub path: String,
    pub name: String,
    /// The structure it sits in, such as `Role`
    pub parent: String,
    pub type_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Paging {
    None,
    /// Input and output token
    Marked(String, String),
    /// The model does not mark paging, but these fields look like it
    Unmarked(Vec<String>),
}

/// Loads all models in a folder, in order of name.
pub fn load_all(folder: &Path, only: Option<&str>) -> Result<Vec<Model>, Error> {
    let read_error = |source| Error::Read {
        path: folder.to_path_buf(),
        source,
    };
    let mut models = Vec::new();
    for entry in std::fs::read_dir(folder).map_err(read_error)? {
        let path = entry.map_err(read_error)?.path();
        if path.extension().is_none_or(|extension| extension != "json") {
            continue;
        }
        let stem = path
            .file_stem()
            .map(|stem| stem.to_string_lossy().into_owned())
            .unwrap_or_default();
        let service = OTHER_NAMES
            .iter()
            .find(|(file, _)| *file == stem)
            .map_or(stem.as_str(), |(_, name)| name);
        if only.is_some_and(|only| only != service && only != stem) {
            continue;
        }
        let text = std::fs::read_to_string(&path).map_err(|source| Error::Read {
            path: path.clone(),
            source,
        })?;
        let file = serde_json::from_str(&text).map_err(|source| Error::Json {
            path: path.clone(),
            source,
        })?;
        models.push(build(service, file)?);
    }
    if models.is_empty() {
        return Err(Error::Nothing(match only {
            Some(only) => format!("model for {only} in {}", folder.display()),
            None => format!("models in {}", folder.display()),
        }));
    }
    models.sort_by(|a, b| a.service.cmp(&b.service));
    Ok(models)
}

#[cfg(test)]
pub fn from_json(service: &str, value: Value) -> Model {
    let file = serde_json::from_value(value).unwrap();
    build(service, file).unwrap()
}

fn build(service: &str, file: File) -> Result<Model, Error> {
    let (id, root) = file
        .shapes
        .iter()
        .find(|(_, shape)| shape.kind == "service")
        .ok_or_else(|| Error::NoService(service.to_string()))?;
    let reader = Reader {
        service,
        shapes: &file.shapes,
        paging: root.traits.get(PAGINATED),
        errors: &root.errors,
        format: Format::of(root),
    };
    let mut calls = Vec::new();
    for (id, shape) in &file.shapes {
        if shape.kind == "operation" {
            calls.push(reader.call(id, shape)?);
        }
    }
    Ok(Model {
        service: service.to_string(),
        format: reader.format,
        iam_prefix: OTHER_PREFIXES
            .iter()
            .find(|(name, _)| *name == service)
            .map(|(_, prefix)| (*prefix).to_owned())
            .or_else(|| text(root.traits.get("aws.api#service")?, "arnNamespace"))
            .unwrap_or_else(|| service.to_string()),
        calls,
        root: Root::of(id, root),
        shapes: file.shapes,
    })
}

struct Reader<'a> {
    service: &'a str,
    shapes: &'a BTreeMap<String, Shape>,
    paging: Option<&'a Value>,
    /// Errors that every call can return
    errors: &'a [Target],
    format: Format,
}

impl<'a> Reader<'a> {
    /// `None` for Smithy's built-in types, which the model does not define.
    fn shape(&self, id: &str) -> Result<Option<&'a Shape>, Error> {
        match self.shapes.get(id) {
            Some(shape) => Ok(Some(shape)),
            None if id.starts_with("smithy.api#") => Ok(None),
            None => Err(Error::MissingShape {
                service: self.service.to_string(),
                shape: id.to_string(),
            }),
        }
    }

    fn call(&self, id: &str, shape: &Shape) -> Result<Call, Error> {
        let mut inputs = Vec::new();
        if let Some(target) = &shape.input
            && let Some(input) = self.shape(&target.target)?
        {
            for (name, member) in &input.members {
                inputs.push(self.input(name, member)?);
            }
        }
        let mut outputs = Vec::new();
        let mut sensitive = Vec::new();
        if let Some(target) = &shape.output {
            let mut walk = Walk {
                reader: self,
                open: Vec::new(),
                fields: &mut outputs,
                sensitive: &mut sensitive,
            };
            walk.visit(target, "", "", "")?;
        }
        Ok(Call {
            name: short(id).to_string(),
            paging: self.paging(shape, &inputs, &outputs),
            inputs,
            outputs,
            sensitive,
            http: shape
                .traits
                .get("smithy.api#http")
                .filter(|_| self.format.is_rest())
                .and_then(|http| Some((text(http, "method")?, text(http, "uri")?))),
            iam_action: shape
                .traits
                .get("aws.iam#iamAction")
                .map(|action| text(action, "name").unwrap_or_else(|| short(id).to_string())),
            output: shape.output.as_ref().map(|output| output.target.clone()),
            unwrapped: answer::is_unwrapped(shape),
            errors: self.errors(shape)?,
            documentation: documentation(&shape.traits),
        })
    }

    fn errors(&self, call: &Shape) -> Result<Vec<String>, Error> {
        let mut codes = Vec::new();
        for error in call.errors.iter().chain(self.errors) {
            // Only the query format has codes that differ from the name of the error.
            let code = self
                .shape(&error.target)?
                .filter(|_| self.format == Format::AwsQuery)
                .and_then(|shape| shape.traits.get("aws.protocols#awsQueryError"))
                .and_then(|error| text(error, "code"));
            codes.push(code.unwrap_or_else(|| short(&error.target).to_string()));
        }
        Ok(codes)
    }

    fn wire_name(&self, name: &str, traits: &BTreeMap<String, Value>) -> Option<String> {
        let get = |key: &str| traits.get(key).and_then(Value::as_str);
        match self.format {
            Format::AwsJson => Some(name.to_string()),
            Format::AwsQuery => Some(get(XML_NAME).unwrap_or(name).to_string()),
            Format::Ec2Query => Some(match get("aws.protocols#ec2QueryName") {
                Some(name) => name.to_string(),
                None => capitalized(get(XML_NAME).unwrap_or(name)),
            }),
            Format::RestJson | Format::RestXml => match get("smithy.api#httpQuery") {
                Some(query) => Some(query.to_string()),
                None => traits
                    .contains_key("smithy.api#httpLabel")
                    .then(|| name.to_string()),
            },
        }
    }

    fn input(&self, name: &str, member: &Target) -> Result<Input, Error> {
        let mut id = member.target.as_str();
        while let Some(items) = self.shape(id)?.and_then(|shape| shape.member.as_ref()) {
            id = &items.target;
        }
        Ok(Input {
            name: name.to_string(),
            wire_name: self.wire_name(name, &member.traits),
            required: member.traits.contains_key(REQUIRED),
            documentation: documentation(&member.traits),
            type_name: short(id).to_string(),
            simple: is_simple(id, self.shape(id)?),
            value: member.clone(),
        })
    }

    fn paging(&self, shape: &Shape, inputs: &[Input], outputs: &[Field]) -> Paging {
        if let Some(own) = shape.traits.get(PAGINATED) {
            // A call may leave these out and take them from the service.
            let get = |key| text(own, key).or_else(|| self.paging.and_then(|all| text(all, key)));
            if let (Some(input), Some(output)) = (get("inputToken"), get("outputToken")) {
                return Paging::Marked(input, output);
            }
        }
        let mut found: Vec<String> = inputs
            .iter()
            .filter(|input| names::is_token(&input.name))
            .map(|input| format!("input {}", input.name))
            .collect();
        found.extend(
            outputs
                .iter()
                .filter(|field| field.path == field.name && names::is_token(&field.name))
                .map(|field| format!("output {}", field.name)),
        );
        if found.is_empty() {
            Paging::None
        } else {
            Paging::Unmarked(found)
        }
    }
}

/// Visits everything in a response, and notes the simple values and the sensitive places.
struct Walk<'a, 'b> {
    reader: &'b Reader<'a>,
    /// Shapes we are inside of, because some types contain themselves
    open: Vec<String>,
    fields: &'b mut Vec<Field>,
    sensitive: &'b mut Vec<String>,
}

impl Walk<'_, '_> {
    fn visit(
        &mut self,
        target: &Target,
        path: &str,
        name: &str,
        parent: &str,
    ) -> Result<(), Error> {
        let id = target.target.as_str();
        if self.open.iter().any(|open| open == id) {
            return Ok(());
        }
        let shape = self.reader.shape(id)?;
        let marked = target.traits.contains_key(SENSITIVE)
            || shape.is_some_and(|shape| shape.traits.contains_key(SENSITIVE));
        // Everything below a sensitive place is sensitive too, so note only the outermost one.
        if marked && !self.inside_sensitive(path) {
            self.sensitive.push(path.to_string());
        }
        if is_simple(id, shape) {
            self.fields.push(Field {
                path: path.to_string(),
                name: name.to_string(),
                parent: parent.to_string(),
                type_name: short(id).to_string(),
            });
        }
        let Some(shape) = shape else {
            return Ok(());
        };
        self.open.push(id.to_string());
        for (member_name, member) in &shape.members {
            let member_path = if path.is_empty() {
                member_name.clone()
            } else {
                format!("{path}.{member_name}")
            };
            // The members of an enum are its values, and all have the built-in type Unit.
            if member.target != "smithy.api#Unit" {
                self.visit(member, &member_path, member_name, short(id))?;
            }
        }
        if let Some(items) = &shape.member {
            self.visit(items, &format!("{path}[]"), name, parent)?;
        }
        if let Some(key) = &shape.key {
            // Map keys are not used as a source of IDs, but they can be sensitive.
            let key_shape = self.reader.shape(&key.target)?;
            if key_shape.is_some_and(|shape| shape.traits.contains_key(SENSITIVE))
                && !self.inside_sensitive(path)
            {
                self.sensitive.push(format!("{path}{{key}}"));
            }
        }
        if let Some(value) = &shape.value {
            self.visit(value, &format!("{path}{{}}"), name, parent)?;
        }
        self.open.pop();
        Ok(())
    }

    fn inside_sensitive(&self, path: &str) -> bool {
        self.sensitive.iter().any(|outer| {
            path.strip_prefix(outer.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(['.', '[', '{']))
        })
    }
}

/// Text, enums and whole numbers. AWS uses numbers for some IDs, such as layer versions.
fn is_simple(id: &str, shape: Option<&Shape>) -> bool {
    match shape {
        Some(shape) => matches!(
            shape.kind.as_str(),
            "string" | "enum" | "intEnum" | "integer" | "long"
        ),
        None => matches!(
            short(id),
            "String" | "Integer" | "PrimitiveInteger" | "Long" | "PrimitiveLong"
        ),
    }
}

/// `com.amazonaws.iam#roleNameType` becomes `roleNameType`.
pub fn short(id: &str) -> &str {
    id.rsplit_once('#').map_or(id, |(_, name)| name)
}

fn capitalized(name: &str) -> String {
    let mut letters = name.chars();
    letters.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(letters).collect()
    })
}

fn text(value: &Value, key: &str) -> Option<String> {
    value.get(key)?.as_str().map(str::to_string)
}

pub fn documentation(traits: &BTreeMap<String, Value>) -> String {
    traits
        .get("smithy.api#documentation")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn call(shapes: Value) -> Call {
        let mut shapes = shapes;
        shapes["x#Svc"] = json!({"type": "service", "traits": {
            "aws.protocols#restJson1": {},
            "smithy.api#paginated": {"inputToken": "Marker", "outputToken": "NextMarker"}
        }});
        let model = from_json("x", json!({ "shapes": shapes }));
        model.calls.into_iter().next().unwrap()
    }

    #[test]
    fn sensitive_paths_are_found_at_any_depth_and_reported_once() {
        let call = call(json!({
            "x#GetIt": {"type": "operation", "output": {"target": "x#Out"}},
            "x#Out": {"type": "structure", "members": {
                "Items": {"target": "x#Items"},
                "Env": {"target": "x#Env"},
                "Direct": {"target": "x#Secret"}
            }},
            "x#Items": {"type": "list", "member": {"target": "x#Item"}},
            "x#Item": {"type": "structure", "members": {
                "Password": {"target": "x#Secret"},
                "Again": {"target": "x#Item"},
                "Plain": {"target": "smithy.api#String"}
            }},
            "x#Env": {"type": "map", "traits": {"smithy.api#sensitive": {}},
                "key": {"target": "x#Secret"}, "value": {"target": "x#Secret"}},
            "x#Secret": {"type": "string", "traits": {"smithy.api#sensitive": {}}}
        }));
        assert_eq!(call.sensitive, ["Direct", "Env", "Items[].Password"]);
    }

    #[test]
    fn sensitive_map_keys_are_found() {
        let call = call(json!({
            "x#GetIt": {"type": "operation", "output": {"target": "x#Out"}},
            "x#Out": {"type": "structure", "members": {"Env": {"target": "x#Env"}}},
            "x#Env": {"type": "map",
                "key": {"target": "x#Secret"}, "value": {"target": "smithy.api#String"}},
            "x#Secret": {"type": "string", "traits": {"smithy.api#sensitive": {}}}
        }));
        assert_eq!(call.sensitive, ["Env{key}"]);
    }

    #[test]
    fn paging_falls_back_to_the_service() {
        let call = call(json!({
            "x#ListIt": {"type": "operation", "traits": {"smithy.api#paginated": {"items": "I"}}}
        }));
        assert_eq!(
            call.paging,
            Paging::Marked("Marker".into(), "NextMarker".into())
        );
    }

    #[test]
    fn paging_that_the_model_does_not_mark_is_reported() {
        let call = call(json!({
            "x#ListIt": {"type": "operation", "input": {"target": "x#In"}},
            "x#In": {"type": "structure", "members": {
                "NextToken": {"target": "smithy.api#String"}}}
        }));
        assert_eq!(
            call.paging,
            Paging::Unmarked(vec!["input NextToken".into()])
        );
    }

    #[test]
    fn inputs_have_the_name_they_are_sent_with() {
        let names = |protocol: &str, member: &str, traits: Value| {
            let model = from_json(
                "x",
                json!({"shapes": {
                    "x#Svc": {"type": "service", "traits": {protocol: {}}},
                    "x#ListIt": {"type": "operation", "input": {"target": "x#In"}},
                    "x#In": {"type": "structure", "members": {
                        member: {"target": "smithy.api#String", "traits": traits}}}
                }}),
            );
            model.calls[0].inputs[0].wire_name.clone()
        };
        let xml = json!({"smithy.api#xmlName": "owner"});
        let some = |name: &str| Some(name.to_string());
        assert_eq!(
            names("aws.protocols#awsJson1_1", "Owners", xml.clone()),
            some("Owners")
        );
        assert_eq!(
            names("aws.protocols#awsQuery", "Owners", xml.clone()),
            some("owner")
        );
        assert_eq!(
            names("aws.protocols#ec2Query", "Owners", xml),
            some("Owner")
        );
        let ec2 = json!({"smithy.api#xmlName": "a", "aws.protocols#ec2QueryName": "B"});
        assert_eq!(names("aws.protocols#ec2Query", "Owners", ec2), some("B"));
        let rest = "aws.protocols#restXml";
        let query = json!({"smithy.api#httpQuery": "max-buckets"});
        assert_eq!(names(rest, "Max", query), some("max-buckets"));
        let label = json!({"smithy.api#httpLabel": {}});
        assert_eq!(names(rest, "Bucket", label), some("Bucket"));
        let header = json!({"smithy.api#httpHeader": "x-amz-owner"});
        assert_eq!(names(rest, "Owner", header), None);
    }

    #[test]
    fn error_codes_depend_on_the_format() {
        let codes = |protocol: &str| {
            let model = from_json(
                "x",
                json!({"shapes": {
                    "x#Svc": {"type": "service", "traits": {protocol: {}}},
                    "x#GetIt": {"type": "operation", "errors": [{"target": "x#GoneFault"}]},
                    "x#GoneFault": {"type": "structure", "traits": {
                        "aws.protocols#awsQueryError": {"code": "Gone"}}}
                }}),
            );
            model.calls[0].errors.clone()
        };
        assert_eq!(codes("aws.protocols#awsQuery"), ["Gone"]);
        assert_eq!(codes("aws.protocols#awsJson1_0"), ["GoneFault"]);
    }

    #[test]
    fn a_missing_shape_is_an_error() {
        let file = serde_json::from_value(json!({"shapes": {
            "x#Svc": {"type": "service"},
            "x#GetIt": {"type": "operation", "output": {"target": "x#Gone"}}
        }}))
        .unwrap();
        assert!(matches!(build("x", file), Err(Error::MissingShape { .. })));
    }
}
