//! Why something can be in use although no link leads to it. Every answer, the view `unused` and the
//! pages say the same, because they all ask here.

use serde_json::{Map, Value};

use crate::values_at;

/// Ends every answer about what nothing uses.
pub(crate) const OUTSIDE: &str =
    "Use from outside this copy is not known, such as by a program that knows the name.";

/// Programs and people connect to these by an address that they often get from outside AWS, or from
/// a secret. So no link says nothing about use.
pub(crate) const BY_ADDRESS: [&str; 21] = [
    "apigateway/rest-api",
    "apigateway/stage",
    "apigatewayv2/api",
    "apigatewayv2/domain-name",
    "apigatewayv2/stage",
    "cloudfront/distribution",
    "cognito-identity/identity-pool",
    "cognito-idp/user-pool",
    "cognito-idp/user-pool-client",
    "ec2/vpc-endpoint",
    "efs/access-point",
    "efs/file-system",
    "eks/cluster",
    "elasticache/cluster",
    "elasticache/replication-group",
    "elasticache/serverless-cache",
    "elbv2/load-balancer",
    "kinesis/consumer",
    "rds/db-cluster",
    "rds/db-instance",
    "route53/hosted-zone",
];

/// The types where the settings say it.
const BY_SETTINGS: [&str; 8] = [
    "autoscaling/group",
    "ec2/instance",
    "ecs/cluster",
    "ecs/service",
    "events/rule",
    "firehose/delivery-stream",
    "lambda/function",
    "scheduler/schedule",
];

/// They exist only inside a cluster, and go away with it.
pub(crate) const PARTS_OF_CLUSTER: [&str; 4] = [
    "eks/addon",
    "eks/fargate-profile",
    "eks/node-group",
    "eks/pod-identity",
];

/// Sources of a function that an answer names.
const MAX_SOURCES: usize = 5;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum OnItsOwn {
    Address,
    /// Someone logs in as a user from outside AWS, and cloudlore does not read when that was last.
    Login,
    /// A rule or a schedule of `EventBridge` that is on, or a Firehose stream that fetches its data
    /// from another stream.
    Event,
    /// A function that Lambda starts with what it fetches from these queues, streams and brokers.
    Arrives(Vec<Source>),
    Running,
    /// Nothing runs now, but its scaling can change that.
    Scaled,
    Stack,
    Part,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Source {
    /// Or the type and name, for an answer that knows them.
    Arn(String),
    /// Brokers that AWS does not run. They only have addresses.
    Kafka(String),
    Unknown,
}

/// Whether [`OnItsOwn::of`] has to know the settings of such a resource.
pub(crate) fn needs_settings(kind: &str) -> bool {
    BY_SETTINGS.contains(&kind)
}

impl OnItsOwn {
    /// The reasons for a resource of the type `kind`, the strongest first. `is_scaled` is true if a
    /// scaling setting of another service is about it.
    pub(crate) fn of(kind: &str, config: &Map<String, Value>, is_scaled: bool) -> Vec<Self> {
        let all = |path: &str| -> Vec<&Value> {
            let (call, path) = path.split_once('.').unwrap_or((path, ""));
            let answer = config.get(call);
            answer.map_or_else(Vec::new, |answer| values_at(answer, path))
        };
        let text = |path: &str| all(path).first().and_then(|value| value.as_str());
        // EC2 and Auto Scaling write numbers as text.
        let is_above_zero = |path: &str| {
            let number = |value: &&Value| match value {
                Value::String(text) => text.parse().unwrap_or(0.0),
                other => other.as_f64().unwrap_or(0.0),
            };
            all(path).iter().any(|value| number(value) > 0.0)
        };
        let one = |is_so: bool, reason: Self| if is_so { vec![reason] } else { Vec::new() };
        match kind {
            "iam/user" => vec![Self::Login],
            "cloudformation/stack" => vec![Self::Stack],
            "events/rule" => {
                let starts = ["ListRules.EventPattern", "ListRules.ScheduleExpression"];
                let is_on = text("ListRules.State") != Some("DISABLED");
                let has_start = starts.iter().any(|path| !all(path).is_empty());
                one(is_on && has_start, Self::Event)
            }
            "scheduler/schedule" => {
                let state = text("ListSchedules.State");
                one(state.is_some_and(|state| state != "DISABLED"), Self::Event)
            }
            "firehose/delivery-stream" => {
                let from =
                    text("DescribeDeliveryStream.DeliveryStreamDescription.DeliveryStreamType");
                one(from.is_some_and(|from| from != "DirectPut"), Self::Event)
            }
            "lambda/function" => {
                let sources = sources(config.get("ListEventSourceMappings"));
                let mut reasons = one(!sources.is_empty(), Self::Arrives(sources));
                let urls = all("ListFunctionUrlConfigs.**.FunctionUrl");
                reasons.extend(one(!urls.is_empty(), Self::Address));
                reasons
            }
            "ec2/instance" => {
                let state = text("DescribeInstances.instanceState.name");
                one(matches!(state, Some("pending" | "running")), Self::Running)
            }
            "ecs/cluster" => {
                let counts = [
                    "runningTasksCount",
                    "pendingTasksCount",
                    "registeredContainerInstancesCount",
                ];
                let mut counts = counts.iter().map(|name| format!("DescribeClusters.{name}"));
                one(counts.any(|path| is_above_zero(&path)), Self::Running)
            }
            "ecs/service" if is_above_zero("DescribeServices.desiredCount") => vec![Self::Running],
            "ecs/service" => one(is_scaled, Self::Scaled),
            "autoscaling/group" => {
                let call = "DescribeAutoScalingGroups";
                if is_above_zero(&format!("{call}.DesiredCapacity")) {
                    return vec![Self::Running];
                }
                let settings = ["DescribePolicies", "DescribeScheduledActions"];
                let can_start = settings.iter().any(|call| {
                    let list = config.get(*call).and_then(Value::as_array);
                    list.is_some_and(|list| !list.is_empty())
                });
                one(can_start, Self::Scaled)
            }
            _ if BY_ADDRESS.contains(&kind) => vec![Self::Address],
            _ if PARTS_OF_CLUSTER.contains(&kind) => vec![Self::Part],
            _ => Vec::new(),
        }
    }

    /// Ends the sentence "Nothing links to it, but ...". `shown` is for text from AWS.
    pub(crate) fn doubt(&self, shown: fn(&str) -> String) -> String {
        let text = match self {
            Self::Address => "programs may know its address",
            Self::Login => "someone may log in as this user",
            Self::Event => "events or its schedule start it",
            Self::Arrives(sources) => {
                return format!("what arrives in {} starts it", names(sources, shown));
            }
            Self::Running => "it is running",
            Self::Scaled => "scaling can start it",
            Self::Stack => "deleting it also deletes what it made",
            Self::Part => "it is a part of its cluster",
        };
        text.to_owned()
    }

    /// The same for the column `maybe_used_by`.
    pub(crate) fn user(&self, shown: fn(&str) -> String) -> String {
        match self {
            Self::Address => "programs that know its address".to_owned(),
            Self::Login => "whoever logs in as this user".to_owned(),
            Self::Event => "events or its schedule".to_owned(),
            Self::Arrives(sources) => format!("what arrives in {}", names(sources, shown)),
            Self::Running | Self::Scaled | Self::Stack | Self::Part => {
                format!("unknown, because {}", self.doubt(shown))
            }
        }
    }

    /// Whether it also says something if other things use the resource.
    pub(crate) fn adds_users(&self) -> bool {
        matches!(
            self,
            Self::Address | Self::Login | Self::Event | Self::Arrives(_)
        )
    }
}

pub(crate) fn names(sources: &[Source], shown: fn(&str) -> String) -> String {
    let named = sources.iter().take(MAX_SOURCES).map(|source| match source {
        Source::Arn(arn) => shown(arn),
        Source::Kafka(server) => format!("Kafka at {}", shown(server)),
        Source::Unknown => "a source that this copy does not name".to_owned(),
    });
    let mut named: Vec<String> = named.collect();
    if sources.len() > MAX_SOURCES {
        named.push(format!("{} more", sources.len() - MAX_SOURCES));
    }
    named.join(" and ")
}

/// What the event source mappings of a function read from, apart from those that are off.
fn sources(mappings: Option<&Value>) -> Vec<Source> {
    let list = match mappings {
        Some(Value::Array(list)) => list.as_slice(),
        Some(one) => std::slice::from_ref(one),
        None => &[],
    };
    let mut found = Vec::new();
    for mapping in list {
        // Without a state, nobody knows that it is off.
        if !mapping.is_object()
            || mapping
                .get("State")
                .is_some_and(|state| state == "Disabled")
        {
            continue;
        }
        let arn = mapping.get("EventSourceArn").and_then(Value::as_str);
        let own = mapping.get("SelfManagedEventSource");
        let servers = own.map_or_else(Vec::new, |own| values_at(own, "Endpoints.*"));
        let source = match (arn, servers.first().and_then(|first| first.as_str())) {
            (Some(arn), _) => Source::Arn(arn.to_owned()),
            (None, Some(server)) => Source::Kafka(server.to_owned()),
            (None, None) => Source::Unknown,
        };
        if !found.contains(&source) {
            found.push(source);
        }
    }
    found
}
