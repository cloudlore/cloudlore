//! What is special about IAM.

use std::sync::{Arc, Mutex};

use super::{gaps, iam, query, xml};
use crate::common::{FakeAws, TempDir, contains, everything};

#[test]
fn iam_documents_are_decoded_and_only_what_is_allowed_now_gives_access() {
    // One old version, and one with a deny.
    let aws = iam(
        "<RoleDetailList/><UserDetailList/><IsTruncated>true</IsTruncated><Marker>2</Marker>
        <Policies><member><PolicyName>p</PolicyName><Arn>arn:aws:iam::111122223333:policy/p</Arn>
        <PolicyVersionList><member><IsDefaultVersion>false</IsDefaultVersion><Document>\
        %7B%22Statement%22%3A%7B%22Effect%22%3A%22Allow%22%2C%22Resource%22%3A%22old%22%7D%7D\
        </Document></member><member><IsDefaultVersion>true</IsDefaultVersion><Document>\
        %7B%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Resource%22%3A%22new%22%7D%2C\
        %7B%22Effect%22%3A%22Deny%22%2C%22Resource%22%3A%22denied%22%7D%5D%7D\
        </Document></member></PolicyVersionList></member></Policies>",
    );
    let mut links = query(
        "iam",
        &aws,
        "SELECT kind || ' ' || to_ref FROM links",
        |out| {
            assert!(
                out.join("aws/111122223333/global/iam/policy/p/config.json")
                    .is_file()
            );
        },
    );
    links.sort();
    assert_eq!(links, ["denies_access_to denied", "grants_access_to new"]);
    assert!(gaps("iam", &aws).is_empty());
}

#[test]
fn a_group_is_used_by_its_members_and_access_by_exclusion_is_shown() {
    let aws = iam(
        "<IsTruncated>false</IsTruncated><UserDetailList><member><UserName>u</UserName>
        <Arn>arn:aws:iam::111122223333:user/u</Arn><GroupList><member>g</member></GroupList>
        <UserPolicyList><member><PolicyDocument>\
        %7B%22Statement%22%3A%7B%22Effect%22%3A%22Allow%22%2C%22NotResource%22%3A%22x%22%7D%7D\
        </PolicyDocument></member></UserPolicyList>
        <Tags><member><Key>db-password</Key><Value>CANARY</Value></member></Tags>
        </member></UserDetailList><GroupDetailList><member><GroupName>g</GroupName>
        <Arn>arn:aws:iam::111122223333:group/team/g</Arn></member></GroupDetailList>",
    );
    let sql = "SELECT kind || ' ' || coalesce(to_id, to_ref) FROM links ORDER BY 1";
    let links = query("iam", &aws, sql, |out| {
        assert!(!contains(&everything(out), "CANARY"));
    });
    assert_eq!(
        links,
        [
            "grants_access_to_all_except x",
            "member_of arn:aws:iam::111122223333:group/team/g"
        ]
    );
}

#[test]
fn a_missing_next_page_is_a_gap() {
    let aws = iam("<IsTruncated>true</IsTruncated>");
    assert_eq!(
        gaps("iam", &aws),
        [
            "GetAccountAuthorizationDetails partial -",
            // It is only asked about the policies on that list.
            "ListPolicyTags partial -"
        ]
    );
}

#[test]
fn global_services_are_signed_for_us_east_1() {
    let (home, aws) = (TempDir::new(), iam("<IsTruncated>false</IsTruncated>"));
    let output = crate::common::cloudlore(home.path(), &aws.url)
        .args([
            "sync",
            "--only",
            "iam",
            "--region",
            "eu-west-1",
            "--out",
            "out",
        ])
        .arg("--test-allowlist")
        .arg(crate::common::workspace("testdata/allowlist.toml"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let scopes = aws.scopes();
    assert_eq!(scopes[0], "eu-west-1/sts");
    assert!(
        scopes[1..].iter().all(|scope| scope == "us-east-1/iam"),
        "{scopes:?}"
    );
}

/// AWS owns the other policies, and refuses to say anything about their tags.
#[test]
fn profiles_and_own_policies_have_tags() {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&asked);
    let aws = FakeAws::start(move |call, input| {
        let tag = |value| {
            format!(
                "<Tags><member><Key>team</Key><Value>{value}</Value></member></Tags>\
                 <IsTruncated>false</IsTruncated>"
            )
        };
        match call {
            "GetAccountAuthorizationDetails" => xml(
                call,
                "<Policies><member><PolicyName>own</PolicyName>\
                 <Arn>arn:aws:iam::111122223333:policy/own</Arn></member>\
                 <member><PolicyName>ReadOnlyAccess</PolicyName>\
                 <Arn>arn:aws:iam::aws:policy/ReadOnlyAccess</Arn></member></Policies>",
            ),
            "ListInstanceProfiles" => xml(
                call,
                "<InstanceProfiles><member><InstanceProfileName>p</InstanceProfileName>\
                 <Arn>arn:aws:iam::111122223333:instance-profile/p</Arn></member></InstanceProfiles>",
            ),
            "ListRoles" => xml(call, ""),
            "ListInstanceProfileTags" => xml(call, &tag("blue")),
            "ListPolicyTags" => {
                seen.lock().unwrap().push(input["PolicyArn"].to_string());
                xml(call, &tag("red"))
            }
            _ => (400, String::new()),
        }
    });
    let sql = "SELECT name || ' ' || tags FROM resources ORDER BY name";
    let found = query("iam", &aws, sql, |_| {});
    let expected = [
        "ReadOnlyAccess {}",
        r#"own {"team":"red"}"#,
        r#"p {"team":"blue"}"#,
    ];
    assert_eq!(found, expected);
    let asked = asked.lock().unwrap();
    assert_eq!(asked.len(), 1);
    assert!(asked[0].contains("policy/own"), "{asked:?}");
}
