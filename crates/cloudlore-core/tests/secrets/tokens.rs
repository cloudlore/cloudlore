//! Keys that are found by how they look, and the secrets next to the ID of an AWS key.

use cloudlore_core::Hider;
use serde_json::json;

use crate::{base64, config};

/// What the made-up keys consist of: 50 letters and digits, and 64 hexadecimal ones.
fn letters() -> (String, String) {
    ("aB3dE5fG7h".repeat(5), "0a1b2c3d".repeat(8))
}

fn with(start: &str, body: &str) -> String {
    format!("{start}{body}")
}

/// Keys that a text names nowhere, only by how their company starts them. Put together here, so that
/// no complete one is in the source.
pub(crate) fn tokens() -> Vec<String> {
    [
        tokens_of_services(),
        password_hashes(),
        tokens_of_aws_and_more_services(),
    ]
    .concat()
}

fn tokens_of_services() -> Vec<String> {
    let (mixed, hex) = letters();
    vec![
        // Resend, Asana, Dropbox, Okta and Vault before version 1.10
        format!("re_{}_{}", &mixed[..8], &mixed[..24]),
        format!("1/{}:{}", "1234567890".repeat(2), &hex[..32]),
        with("sl.", &"aB3dE5fG7h".repeat(13)),
        with("sl.u.", &"aB3dE5fG7h".repeat(13)),
        with("00", &mixed[..40]),
        with("hvs.", &mixed[..24]),
        // Square, Mailchimp, Mailgun, Heroku, Artifactory, Azure, PostHog, Airtable, Render, Netlify,
        // Fly and LangSmith
        with("EAAA", &"aB3dE5fG7h".repeat(6)),
        format!("{}-us12", &hex[..32]),
        format!("{}-{}-{}", &hex[..32], &hex[..8], &hex[8..16]),
        with("HRKU-AA", &mixed),
        with("HRKU-", "01234567-89ab-cdef-0123-456789abcdef"),
        with("cmVmdGtu", &"aB3dE5fG7h".repeat(6)[..56]),
        with("abc8Q~", &mixed[..34]),
        with("phx_", &mixed[..43]),
        format!("pat{}.{hex}", &mixed[..14]),
        with("rnd_", &mixed[..28]),
        with("nfp_", &mixed[..36]),
        with("fm2_", &mixed),
        format!("lsv2_pt_{}_{}", &hex[..32], &hex[..10]),
        // Google: client secret, refresh token, code
        with("GOCSPX-", &mixed[..28]),
        with("1//", &mixed[..43]),
        with("1//0", &mixed),
        with("4/0A", &mixed),
        // Atlassian
        with("ATATT3xFfGF0", &mixed),
        with("ATCTT3xFfGN0", &mixed),
        with("ATBB", &mixed[..32]),
        // New Relic
        with("NRAK-", &"A1B2C".repeat(5)),
        with("NRII-", &mixed[..32]),
        with("NRIQ-", &mixed[..32]),
        with("NRJS-", &hex[..19]),
        with(&hex[..36], "NRAL"),
        // Databricks
        with("dapi", &hex[..32]),
        with("dapi", &format!("{}-2", &hex[..32])),
        with("dose", &hex[..32]),
        // Linear
        with("lin_api_", &mixed[..40]),
        with("lin_oauth_", &hex),
        with("lin_wh_", &mixed[..40]),
        // Sentry
        with("sntryu_", &hex),
        with("sntrys_", &format!("eyJ{mixed}_{}", &mixed[..43])),
        with("sntrym_", &format!("eyJ{mixed}_{}", &mixed[..43])),
        with("sntrya_", &hex),
        with("sntryi_", &hex),
        // Tailscale, Groq, Doppler, PlanetScale
        with("tskey-auth-", &format!("kA1b2C3CNTRL-{}", &mixed[..32])),
        with("tskey-api-", &format!("kA1b2C3CNTRL-{}", &mixed[..32])),
        with("tskey-client-", &format!("kA1b2C3CNTRL-{}", &mixed[..32])),
        with("gsk_", &format!("{mixed}ab")),
        with("dp.pt.", &mixed[..43]),
        with("dp.st.prod.", &mixed[..43]),
        with("dp.st.", &mixed[..43]),
        with("dp.said.", &mixed[..43]),
        with("pscale_tkn_", &mixed[..43]),
        with("pscale_pw_", &mixed[..43]),
        with("pscale_oauth_", &mixed[..43]),
        // Terraform, Notion, Postman, age, Pulumi, Supabase, Telegram
        with(&mixed[..14], &format!(".atlasv1.{mixed}{}", &mixed[..17])),
        with("ntn_", &mixed[..46]),
        with("PMAK-", &format!("{}-{}", &hex[..24], &hex[..34])),
        with("AGE-SECRET-KEY-1", &"QPZRY9X8GF2TVDW0".repeat(4)[..58]),
        with("pul-", &hex[..40]),
        with("sbp_", &hex[..40]),
        with("sbp_oauth_", &hex[..40]),
        with("sb_secret_", &format!("{}_{}", &mixed[..22], &hex[..8])),
        with("110201543:", &format!("AAH{}", &mixed[..32])),
        // GitLab, Docker, Sonar, CircleCI, 1Password, Pinecone, Mapbox and Buildkite
        with("glagent-", &mixed[..50]),
        with("glimt-", &mixed[..25]),
        with("glffct-", &mixed[..20]),
        with("gloas-", &hex),
        with("dckr_oat_", &mixed[..32]),
        with("squ_", &hex[..40]),
        with("sqp_", &hex[..40]),
        with("sqa_", &hex[..40]),
        with("CCIPRJ_", &format!("{}_{}", &mixed[..22], &hex[..40])),
        with("ops_eyJ", &mixed.repeat(4)),
        with("pcsk_", &format!("{}_{}", &mixed[..6], &mixed[..50])),
        with("sk.eyJ", &format!("{mixed}.{}", &mixed[..22])),
        with("bkua_", &hex[..40]),
    ]
}

fn password_hashes() -> Vec<String> {
    let (mixed, _) = letters();
    vec![
        // Password hashes
        with("$apr1$", &format!("a1b2c3d4${}", &mixed[..22])),
        with("$$apr1$$", &format!("a1b2c3d4$${}", &mixed[..22])),
        with("$1$", &format!("a1b2c3d4${}", &mixed[..22])),
        with("$2y$", &format!("10${mixed}aB3")),
        with("$2b$", &format!("12${mixed}aB3")),
        with("$5$", &format!("rounds=5000$a1b2c3d4${}", &mixed[..43])),
        with("$6$", &format!("a1b2c3d4${mixed}{}", &mixed[..36])),
        with("$y$", &format!("j9T$a1b2c3d4${}", &mixed[..43])),
        with(
            "$argon2id$",
            &format!("v=19$m=65536,t=3,p=4$YWJjZGVm${}", &mixed[..43]),
        ),
        with(
            "pbkdf2_sha256$",
            &format!("600000$a1b2c3d4${}=", &mixed[..43]),
        ),
        with(
            "SCRAM-SHA-256$",
            &format!("4096:YWJjZGVm${}=:{}=", &mixed[..43], &mixed[..43]),
        ),
        with("{SSHA}", &mixed[..32]),
        with("*", &"0A1B2C3D".repeat(5)),
    ]
}

fn tokens_of_aws_and_more_services() -> Vec<String> {
    let (mixed, hex) = letters();
    vec![
        // Bedrock, and the session tokens of AWS
        with("ABSK", &format!("{mixed}{mixed}=")),
        with("bedrock-api-key-", &mixed),
        with("IQoJb3JpZ2lu", &format!("X2Vj{mixed}/+{mixed}==")),
        with("FwoGZXIvYXdz", &format!("E{mixed}/+{mixed}==")),
        // Twilio, Mailgun, Square, Brevo, Figma, Replicate, xAI, Perplexity, NVIDIA
        with("SK", &hex[..32]),
        with("key-", &hex[..32]),
        with("sq0atp-", &mixed[..22]),
        with("sq0csp-", &mixed[..43]),
        with("xkeysib-", &format!("{hex}-{}", &mixed[..16])),
        with("figd_", &mixed[..40]),
        with("r8_", &mixed[..37]),
        with("xai-", &mixed),
        with("pplx-", &mixed[..48]),
        with("nvapi-", &mixed),
        // CircleCI, Dynatrace, RubyGems, NuGet, Artifactory, HubSpot, Discord
        with("CCIPAT_", &format!("{}_{}", &mixed[..22], &hex[..40])),
        with(
            "dt0c01.",
            &format!("{}.{}", "A1B2C3D4".repeat(3), "A1B2C3D4".repeat(8)),
        ),
        with("rubygems_", &hex[..48]),
        with("oy2", &"a1b2c3d4".repeat(6)[..43]),
        with("AKCp8", &format!("{mixed}{mixed}")),
        with("pat-na1-", "0a1b2c3d-0a1b-2c3d-4e5f-0a1b2c3d4e5f"),
        with(
            &base64(b"123456789012345678"),
            &format!(".Gh1J2k.{}", &mixed[..38]),
        ),
    ]
}

#[test]
fn keys_without_a_name_are_found_by_how_they_start() {
    let hider = Hider::new(Vec::new()).unwrap();
    // Vault before version 1.10
    let old = format!("s.{}", &"aB3dE5fG7h".repeat(3)[..24]);
    assert_eq!(hider.text(&format!("use {old}")).as_str(), "use s.[hidden]");
    for token in tokens() {
        for (text, wanted) in [
            (token.clone(), "[hidden]"),
            (format!("use {token} here"), "use [hidden] here"),
            (format!("x='{token}'"), "x='[hidden]'"),
        ] {
            assert_eq!(hider.text(&text).as_str(), wanted, "{token}");
        }
    }
}

#[test]
fn the_address_of_a_hook_in_mattermost_is_hidden() {
    let hider = Hider::new(Vec::new()).unwrap();
    let id = "a1b2c3d4".repeat(4);
    let clean = hider.text(&format!("https://chat.example.com/hooks/{}", &id[..26]));
    assert_eq!(clean.as_str(), "https://chat.example.com/hooks/[hidden]");
    let other = "https://example.com/hooks/orders-created";
    assert_eq!(hider.text(other).as_str(), other);
}

/// Put together here, so that no complete one is in the source.
fn aws_keys() -> (String, String) {
    let id = format!("AKIA{}", "A1B2C3D4".repeat(2));
    (id, "wJalrXUtnFEMI/K7MDENG+bPxRfiCYzq7mRk2Lp9".to_owned())
}

#[test]
fn the_secret_next_to_the_id_of_an_aws_key_is_hidden_too() {
    let hider = Hider::new(Vec::new()).unwrap();
    let (id, secret) = aws_keys();
    assert_eq!(secret.len(), 40);
    for between in [
        ":",
        " ",
        "/",
        "//",
        "\\n",
        "%3A",
        "+",
        " | ",
        ", ",
        ", secret ",
        "\n",
        "' '",
        "\",\"",
        " and then ",
    ] {
        let text = format!("echo {id}{between}{secret} > /x");
        let wanted = format!("echo [hidden]{between}[hidden] > /x");
        assert_eq!(hider.text(&text).as_str(), wanted);
        let text = format!("echo {secret}{between}{id} > /x");
        assert_eq!(hider.text(&text).as_str(), wanted);
    }
    for text in [
        format!(r#"{{"a":"{id}","b":"{secret}"}}"#),
        format!(r#"{{"a":"{secret}","b":"{id}"}}"#),
        format!(r#"x {{"a":"{id}","b":"{secret}"}} y"#),
        // The ID or the secret can be a name too.
        format!(r#"{{"{id}":"{secret}"}}"#),
        format!(r#"{{"{secret}":"{id}"}}"#),
        format!(r#"{{"accounts":{{"{id}":{{"secret":"{secret}"}}}}}}"#),
        format!(r#"{{"{id}":1,"{secret}":2}}"#),
        format!(r#"x {{"{id}":"{secret}"}} y"#),
        format!(r#"[{{"name":"a","value":"{id}"}},{{"name":"b","value":"{secret}"}}]"#),
    ] {
        let clean = hider.text(&text);
        assert!(!clean.as_str().contains(&secret), "{}", clean.as_str());
    }
    let encoded = secret.replace('/', "%2F").replace('+', "%2B");
    let clean = hider.text(&format!("a={id}%3A{encoded}&b=1"));
    assert_eq!(clean.as_str(), "a=[hidden]%3A[hidden]&b=1");
    let far = json!({"id": id, "k1": "a", "k2": "b", "k3": "c", "s": secret}).to_string();
    assert!(!hider.text(&far).as_str().contains(&secret));
    for list in [
        json!(["app", id, secret]),
        json!(["app", id, "eu-west-1", secret]),
        json!([format!("--id={id}"), secret]),
    ] {
        let clean = config(json!({"Command": list, "Other": ["a", "b"]})).to_string();
        assert!(!clean.contains(&secret), "{clean}");
        assert!(clean.contains(r#""Other":["a","b"]"#), "{clean}");
    }
    // Two keys, and a secret that is a few lines away.
    let other: String = secret.chars().rev().collect();
    let far = "export AWS_DEFAULT_REGION=eu-west-1\n".repeat(4);
    for text in [
        format!("{id}\n{id}\n{secret}\n{other}\n"),
        format!("{secret}, {id}, {other}"),
        format!("export A={id}\n{far}export B={secret}\nexport C={other}\n"),
    ] {
        let clean = hider.text(&text);
        assert!(!clean.as_str().contains(&secret), "{}", clean.as_str());
        assert!(!clean.as_str().contains(&other), "{}", clean.as_str());
        assert_eq!(hider.text(clean.as_str()).as_str(), clean.as_str());
    }
    // Without an ID, it can be anything. A hash close to one is only a hash.
    assert_eq!(hider.text(&secret).as_str(), secret);
    let hash = "0a1b2c3d4e5f60718293a4b5c6d7e8f901234567";
    let text = format!("{id} was in a file {} at {hash}", "x ".repeat(40));
    assert!(hider.text(&text).as_str().contains(hash));
}
