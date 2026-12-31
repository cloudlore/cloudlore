//! Buckets, which are read in their own region.

use super::{GAPS, column};
use crate::common::{FakeAws, TempDir, cloudlore, sync_only, workspace};

/// Without this, a bucket with a public policy looks public although the account blocks it.
#[test]
fn the_block_of_the_whole_account_is_collected() {
    let aws = FakeAws::start(|path, _| {
        let body = if path.starts_with("/v20180820/") {
            "<R><BlockPublicPolicy>true</BlockPublicPolicy></R>"
        } else {
            "<R><Buckets/></R>"
        };
        (200, body.to_owned())
    });
    let home = TempDir::new();
    let output = sync_only("s3", home.path(), &aws.url);
    assert!(output.status.success(), "{output:?}");
    let block = "SELECT type || ' ' || json_extract(config, '$.GetPublicAccessBlock.BlockPublicPolicy') FROM resources";
    let out = home.path().join("out");
    assert_eq!(column(&out, block), ["public-access-block true"]);
}

fn buckets(region: &'static str) -> FakeAws {
    FakeAws::start(move |path, _| {
        let error = |code: &str| (404, format!("<Error><Code>{code}</Code></Error>"));
        if path.starts_with("/?") {
            let bucket = format!(
                "<Bucket><Name>b.1</Name><BucketRegion>{region}</BucketRegion>\
                 <BucketArn>arn:aws:s3:::b.1</BucketArn></Bucket>"
            );
            return (200, format!("<R><Buckets>{bucket}</Buckets></R>"));
        }
        match path {
            "/b.1?policy" => (200, r#"{"Statement": [{"Principal": "*"}]}"#.to_owned()),
            "/b.1?encryption" => error("ServerSideEncryptionConfigurationNotFoundError"),
            "/b.1?publicAccessBlock" => error("NoSuchPublicAccessBlockConfiguration"),
            "/b.1?ownershipControls" => error("OwnershipControlsNotFoundError"),
            "/b.1?tagging" => error("NoSuchTagSet"),
            "/b.1?replication" => error("ReplicationConfigurationNotFoundError"),
            "/b.1?website" => error("NoSuchWebsiteConfiguration"),
            "/b.1?lifecycle" => error("NoSuchLifecycleConfiguration"),
            "/v20180820/configuration/publicAccessBlock" => {
                error("NoSuchPublicAccessBlockConfiguration")
            }
            _ => (200, "<R/>".to_owned()),
        }
    })
}

#[test]
fn a_bucket_is_read_in_its_own_region() {
    let (home, aws) = (TempDir::new(), buckets("eu-west-1"));
    let output = sync_only("s3", home.path(), &aws.url);
    assert!(output.status.success(), "{output:?}");
    let out = home.path().join("out");
    assert_eq!(column(&out, GAPS), Vec::<String>::new());
    let config = "SELECT region || ' ' || json_extract(config, '$.GetBucketPolicy.Policy.Statement[0].Principal')
        FROM resources WHERE type = 'bucket'";
    assert_eq!(column(&out, config), ["eu-west-1 *"]);
    for (call, scope) in aws.calls().iter().zip(aws.scopes()) {
        let expected = if call.starts_with("/b.1") {
            "eu-west-1/s3"
        } else {
            "us-east-1/"
        };
        assert!(scope.starts_with(expected), "{call} {scope}");
    }
}

/// Buckets are read once, from a region that depends on the others.
#[test]
fn a_diff_does_not_call_buckets_unread_if_they_were_read_from_another_region() {
    let (home, aws) = (TempDir::new(), buckets("eu-west-1"));
    for regions in ["eu-west-1", "eu-west-1,us-east-1"] {
        let mut command = cloudlore(home.path(), &aws.url);
        let output = command
            .args(["sync", "--only", "s3", "--region", regions, "--out", "out"])
            .arg("--test-allowlist")
            .arg(workspace("testdata/allowlist.toml"))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }
    let mut command = cloudlore(home.path(), "");
    let output = command.args(["diff", "--from", "out"]).output().unwrap();
    let diff = String::from_utf8(output.stdout).unwrap();
    assert!(diff.contains(": no changes."), "{diff}");
    assert!(!diff.contains("read before"), "{diff}");
}

#[test]
fn an_odd_region_is_never_used() {
    let (home, aws) = (TempDir::new(), buckets("evil.example/../.."));
    assert!(sync_only("s3", home.path(), &aws.url).status.success());
    let gaps = column(&home.path().join("out"), GAPS);
    assert!(
        gaps.contains(&"ListBuckets partial 0".to_owned()),
        "{gaps:?}"
    );
    assert!(!aws.calls().iter().any(|call| call.contains("b.1")));
}

#[test]
fn a_bucket_without_any_settings_is_complete() {
    let aws = FakeAws::start(|path, _| {
        let code = match path {
            "/b?policy" => "NoSuchBucketPolicy",
            "/b?encryption" => "ServerSideEncryptionConfigurationNotFoundError",
            "/b?publicAccessBlock" | "/v20180820/configuration/publicAccessBlock" => {
                "NoSuchPublicAccessBlockConfiguration"
            }
            "/b?ownershipControls" => "OwnershipControlsNotFoundError",
            "/b?tagging" => "NoSuchTagSet",
            "/b?replication" => "ReplicationConfigurationNotFoundError",
            "/b?website" => "NoSuchWebsiteConfiguration",
            "/b?lifecycle" => "NoSuchLifecycleConfiguration",
            path if path.starts_with("/?") => {
                let bucket = "<Bucket><Name>b</Name><BucketRegion>us-east-1</BucketRegion>\
                    <BucketArn>arn:aws:s3:::b</BucketArn></Bucket>";
                return (200, format!("<R><Buckets>{bucket}</Buckets></R>"));
            }
            _ => return (200, "<R/>".to_owned()),
        };
        (404, format!("<Error><Code>{code}</Code></Error>"))
    });
    let home = TempDir::new();
    assert!(sync_only("s3", home.path(), &aws.url).status.success());
    let out = home.path().join("out");
    assert_eq!(column(&out, GAPS), Vec::<String>::new());
    let not_set = "SELECT count(*) || '' FROM coverage WHERE status = 'not_set'";
    assert_eq!(column(&out, not_set), ["9"]);
}
