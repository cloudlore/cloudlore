//! Profiles, proxies and addresses of the login.

use super::*;

#[test]
fn a_chain_of_profiles_ends_also_in_a_loop() {
    let mut role = Profile::new("role", None, None);
    role.source = Some("base".into());
    let mut lost = Profile::new("lost", None, None);
    lost.source = Some("lost".into());
    let known = [Profile::new("base", None, None), role, lost];
    for (start, expected) in [("role", &["role", "base"][..]), ("lost", &["lost"])] {
        let chain = chain(&known, start);
        let names: Vec<&str> = chain.iter().map(|profile| profile.name.as_str()).collect();
        assert_eq!(names, expected);
    }
}

#[test]
fn a_command_with_an_odd_name_is_safe_to_paste() {
    for (name, wanted) in [
        ("team/ann.dev@x-1_y", "team/ann.dev@x-1_y"),
        ("my profile", "'my profile'"),
        ("a;b", "'a;b'"),
        ("$(x)", "'$(x)'"),
        ("it's", r"'it'\''s'"),
        ("", "''"),
    ] {
        assert_eq!(quote(name), wanted);
    }
}

/// The same proxy as the requests to AWS. Only the real settings of macOS cannot be tested here.
#[test]
fn the_proxy_of_the_system_counts_if_no_variable_names_one() {
    let system = || Matcher::builder().https("proxy.example:3128");
    let with = |variable: &'static str, value: &'static str| {
        move |name: &str| (name == variable).then(|| value.to_owned())
    };
    let none = |_: &str| None;
    let found = proxy(none, || system().build());
    let expected = (
        "the system settings",
        "http://proxy.example:3128/".to_owned(),
    );
    assert_eq!(found, Some(expected.clone()));
    for variable in PROXY_VARIABLES.concat() {
        let found = proxy(with(variable, "http://mine:1"), || system().build());
        assert_eq!(found, Some((variable, "http://mine:1".to_owned())));
    }
    // A rule for one address of AWS must not switch off the proxy for the others.
    let found = proxy(none, || system().no("amazonaws.com,10.0.0.0/8").build());
    assert_eq!(found, Some(expected));
    assert_eq!(proxy(none, || system().no("*").build()), None);
    // One that is only for requests without encryption is never used.
    let http = || Matcher::builder().http("proxy.example:3128").build();
    assert_eq!(proxy(none, http), None);
    assert_eq!(proxy(none, || Matcher::builder().build()), None);
}

/// As the requests to AWS do it. Otherwise the login takes the proxy, and they do not.
#[test]
fn an_empty_variable_hides_the_one_in_small_letters() {
    let with = |all: &'static [(&str, &str)]| {
        move |name: &str| {
            let mut all = all.iter();
            all.find(|(set, _)| *set == name)
                .map(|(_, value)| (*value).to_owned())
        }
    };
    let none = || Matcher::builder().build();
    let found = proxy(
        with(&[("HTTPS_PROXY", ""), ("https_proxy", "http://x:1")]),
        none,
    );
    assert_eq!(found, None);
    let both = &[("HTTPS_PROXY", ""), ("all_proxy", "http://x:1")];
    let found = proxy(with(both), none);
    assert_eq!(found, Some(("all_proxy", "http://x:1".to_owned())));
    let rules = with(&[("NO_PROXY", ""), ("no_proxy", "amazonaws.com")]);
    assert_eq!(no_proxy(rules), THIS_MACHINE);
}

#[test]
fn the_aws_library_must_use_the_same_address() {
    let (here, other) = (Some("http://127.0.0.1:1"), Some("http://127.0.0.1:2"));
    for (ours, library) in [(here, None), (None, here), (here, other)] {
        assert!(same_address(ours, library).is_err(), "{ours:?} {library:?}");
    }
    assert!(same_address(here, here).is_ok() && same_address(None, None).is_ok());
}

#[test]
fn the_rules_of_the_user_and_this_machine_need_no_proxy() {
    let uses_proxy = |rules: Option<(&str, &str)>, address: &str| {
        let set = |name: &str| {
            rules
                .filter(|(set, _)| *set == name)
                .map(|(_, all)| all.into())
        };
        let system = Matcher::builder()
            .https("proxy.example:1")
            .no(no_proxy(set));
        system
            .build()
            .intercept(&address.parse().unwrap())
            .is_some()
    };
    let sts = "https://sts.us-east-1.amazonaws.com";
    assert!(uses_proxy(None, sts));
    for name in ["NO_PROXY", "no_proxy"] {
        assert!(!uses_proxy(Some((name, "x.example, .amazonaws.com")), sts));
        assert!(!uses_proxy(Some((name, "*")), sts));
        assert!(uses_proxy(Some((name, "x.example")), sts));
        for here in [
            "https://127.0.0.1:1",
            "https://localhost:1",
            "https://[::1]:1",
        ] {
            assert!(!uses_proxy(Some((name, "x.example")), here));
            assert!(!uses_proxy(None, here));
        }
    }
}
