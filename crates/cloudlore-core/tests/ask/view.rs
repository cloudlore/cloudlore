//! The command and the view.

use cloudlore_core::Status;

use crate::common::{Copy, resource};
use crate::helpers::{ALL_BUT, MAYBE, PATH, allow, grant, open, parameter, section, sql};

/// The command and the view must agree.
#[test]
fn a_policy_for_all_but_some_may_use_the_rest() {
    let but = |name: &str, detail: &str| {
        let mut role = resource("iam", "role", name);
        grant(&mut role, ALL_BUT, "arn:aws:sqs:::queue/x", detail);
        role
    };
    let queue = |name| resource("sqs", "queue", name);
    let bucket = |name| {
        let mut bucket = resource("s3", "bucket", name);
        bucket.arn = Some(format!("arn:aws:s3:::{name}"));
        bucket
    };
    let table = resource("dynamodb", "table", "t");
    let mut own = but(
        "own",
        "dynamodb:Scan NotResource: arn:aws:dynamodb:::table/x",
    );
    own.arn = Some("arn:aws:iam:::role/aws-service-role/x/own".into());
    let mut deny = resource("iam", "role", "deny");
    let detail = "dynamodb:Scan NotResource: arn:aws:dynamodb:::table/x";
    grant(&mut deny, "denies_access_to_all_except", "x", detail);
    let all = vec![
        but(
            "app",
            "sqs:Send Condition: {\"a\":\"b, c\"} NotResource: arn:aws:sqs:::queue/a, arn:aws:sqs:::queue/b*",
        ),
        // The second statement is about buckets. The exception covers all of `whole`, only the
        // objects of `inside`, and only `outer` itself.
        but(
            "files",
            "logs:Get NotResource: arn:aws:logs:::x; S3:GetObject NotResource: \
             arn:aws:s3:::whole*, arn:aws:s3:::inside/*, arn:aws:s3:::outer, arn:aws:s3:::${aws:username}",
        ),
        // None of these says anything about use. The exception and the condition name a service,
        // and the actions do not.
        but("admin", "* NotResource: arn:aws:dynamodb:::table/x"),
        but(
            "most",
            "NotAction: dynamodb:Scan NotResource: arn:aws:dynamodb:::table/x",
        ),
        but(
            "asked",
            "kms:Get Condition: {\"x\":\"dynamodb:Scan\"} NotResource: arn:aws:kms:::key/x",
        ),
        but(
            "odd",
            "sns:Get Condition: {\"a\":\"b; c\"} NotResource: arn:aws:sns:::topic/x",
        ),
        resource("sns", "topic", "x"),
        resource("sns", "topic", "y"),
        own,
        deny,
        queue("a"),
        queue("b1"),
        queue("c"),
        bucket("whole"),
        bucket("inside"),
        bucket("outer"),
        table,
    ];
    let copy = Copy::write("ask-all-but", all, Status::Ok);
    let none = "Nothing in this copy uses these:";
    let text = |kind| open(&copy).unused(Some(kind)).unwrap();
    assert_eq!(section(&text("queue"), none), ["- sqs/queue: a, b1"]);
    assert_eq!(section(&text("queue"), MAYBE), ["- sqs/queue: c"]);
    assert_eq!(section(&text("bucket"), none), ["- s3/bucket: whole"]);
    assert_eq!(
        section(&text("bucket"), MAYBE),
        ["- s3/bucket: inside, outer"]
    );
    assert_eq!(section(&text("table"), none), ["- dynamodb/table: t"]);
    assert!(!text("table").contains(MAYBE));
    assert_eq!(section(&text("topic"), none), ["- sns/topic: x"]);
    assert_eq!(section(&text("topic"), MAYBE), ["- sns/topic: y"]);
    let view = "SELECT name, maybe_used_by FROM unused
        WHERE service != 'iam' ORDER BY service, name";
    let view = sql(&copy, view).unwrap();
    let rows = "\nt | null\ninside | `role files`\nouter | `role files`\nwhole | null\nx | null\ny | `role odd`\na | null\nb1 | null\nc | `role app`\n9 rows";
    assert!(view.contains(rows), "{view}");
}

/// The rows 1 to 4 of the comparison in the audit.
#[test]
fn the_view_says_what_the_command_says() {
    let mut victim = resource("iam", "role", "victim");
    victim.arn = Some("arn:aws:iam::1:role/victim".into());
    let mut api = resource("apigateway", "rest-api", "api");
    api.arn = Some("arn:aws:apigateway:r::/restapis/abc".into());
    let mut table = resource("dynamodb", "table", "t");
    table.arn = Some("arn:aws:dynamodb:r:1:table/t".into());
    let mut group = resource("logs", "log-group", "g");
    group.arn = Some("arn:aws:logs:r:1:log-group:/g".into());
    let mut queue = resource("sqs", "queue", "ann");
    queue.arn = Some("arn:aws:sqs:r:1:ann".into());
    let all = vec![
        victim,
        api,
        table,
        group,
        queue,
        resource("ec2", "instance", "i"),
        allow(
            "variable",
            "arn:aws:sqs:*:*:${aws:username}",
            "sqs:SendMessage",
        ),
        allow("assume", "*", "sts:AssumeRole"),
        allow("session", "*", "ssm:StartSession"),
        allow(
            "stream",
            "arn:aws:dynamodb:*:*:table/*/stream/*",
            "dynamodb:GetRecords",
        ),
        allow(
            "log",
            "arn:aws:logs:*:*:log-group:/*:log-stream:a",
            "logs:PutLogEvents",
        ),
        // A wildcard inside the name of the service says something, and one alone does not.
        allow("some", "*", "dynamo*:Get*"),
        allow("all", "*", "*"),
        allow("strange", "*", "*:Get*"),
    ];
    let reason = [(
        "use_not_read",
        r#"[{"types": ["sqs/queue"], "reason": "Not seen."}]"#,
    )];
    let copy = Copy::write_with("ask-same-answer", all, Status::Ok, &reason);
    let view = "SELECT name, maybe_used_by, not_read FROM unused
        WHERE name IN ('victim', 't', 'g', 'ann', 'i') ORDER BY name";
    let view = sql(&copy, view).unwrap();
    let expected = "\nann | `role variable` | `Not seen.`\ng | `role log` | null\ni | `role session` | \
        null\nt | `role some,role stream` | null\nvictim | `role assume` | null\n";
    assert!(view.contains(expected), "{view}");
    let text = open(&copy).unused(None).unwrap();
    for line in [
        "- dynamodb/table: t",
        "- ec2/instance: i",
        "- logs/log-group: g",
        "- sqs/queue: ann",
    ] {
        assert!(
            section(&text, MAYBE).contains(&line.to_owned()),
            "{line}: {text}"
        );
    }
    let maybe = section(&text, MAYBE);
    let roles = maybe.iter().find(|line| line.starts_with("- iam/role: "));
    assert!(roles.unwrap().ends_with(", victim"), "{text}");
}

/// `sql` has no names for the wildcard, so the table has them ready.
#[test]
fn the_example_query_finds_the_wildcards_that_the_command_finds() {
    let mut api = resource("apigateway", "rest-api", "api");
    api.arn = Some("arn:aws:apigateway:r::/restapis/abc".into());
    let all = vec![
        api,
        parameter("app/db"),
        allow(
            "call",
            "arn:aws:execute-api:*:*:*/prod/*",
            "execute-api:Invoke",
        ),
        allow("path", "arn:aws:ssm:r:1:parameter/app", PATH),
        allow("exact", "arn:aws:ssm:r:1:parameter/app", "ssm:GetParameter"),
        allow("other", "arn:aws:sqs:*:*:*", "sqs:SendMessage"),
    ];
    let copy = Copy::write("ask-example", all, Status::Ok);
    let guide = open(&copy).sql(None).unwrap();
    let query = guide
        .split("-- Whose policies let them access it")
        .nth(1)
        .unwrap();
    let query = query
        .split_once('\n')
        .unwrap()
        .1
        .split("\n-- ")
        .next()
        .unwrap();
    for (kind, name, who) in [
        ("rest-api", "api", "call"),
        ("parameter", "/app/db", "path"),
    ] {
        let text = sql(&copy, &query.replace("TYPE", kind).replace("NAME", name)).unwrap();
        assert!(text.contains(&format!("\nrole | {who} | ")), "{text}");
        assert!(text.contains("\n1 rows"), "{text}");
    }
}
