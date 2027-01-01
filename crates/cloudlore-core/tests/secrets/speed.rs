//! Texts that repeat one part many times, which must not take long to go through.

use std::time::{Duration, Instant};

use cloudlore_core::Hider;

/// Parts that start something the scanner looks for, again and again.
const REPEATED: &[&str] = &[
    "password for a(b) ",
    "password for a'b:c ",
    "password is a1b2c3=(",
    "stringData:\n  a: a1b2c3\n",
    "password=\"",
    "password=\"\\",
    "-u ",
    "://a:",
    "mysql -p",
    "sqlcmd \\\n",
    "mongo \"",
    "redis-cli auth ",
    "echo AUTH ",
    "password=a,",
    "[{\"a\":",
    "SORT_KEY=",
    "sort_key={",
    "sort_key=\"",
    "--sort-key ",
    "stripe_key.",
    "a:b@",
    "a:b@c(",
    "a:b@h:1/",
    "vault login -a ",
    "vault kv put a ",
    "sqlplus -s ",
    "openssl -k ",
    "[\"a\",",
    "[\"",
    "[[\"a\",",
    "CMD [\"-a\"] ",
    "[[1,",
    "%25",
    "%7B%22a%22:",
    "%22%5C",
    "a@b:",
    "://a@b:",
    "a:b@$",
    "a:b@${a",
    "a:b@{{",
    "a:b@`",
    "a:b@<a",
    "a:b@$(",
    "password=a\\ b",
    "getenv(\"token\",",
    "ENV A_TOKEN ",
    "ConvertTo-SecureString -Force ",
    "ngrok ",
    "identified by ",
    "token:a",
    "image: token:",
    "ssl_key=/a",
    "--ssl-key /a",
    "\"--password=a",
    "password=&quot;",
    "$6$a",
    "1:",
    "{\"a\":",
    "{\"a\":{\"b\":1},",
    "{\"a\":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],\"b\":",
    "password={",
    "password={a}",
    "password:\n",
    "password:\n  a: 1\n",
    "password: !a ",
    "password: &a !a |\n",
    "chpasswd <<E\n",
    "a:b\n",
    "AKIAA1B2C3D4A1B2C3D4 ",
    "AKIAA1B2C3D4A1B2C3D4/",
    "QUJD",
    "QUJDQUJDQUJDQUJDQUJDQUJDQUJDQUJDQUJDQUJDQUJDQUJDQUJDQUJDQUJDQUJD\n",
    "cGFzc3dvcmQ9YWJjZGVmZ2hpams= ",
    "curl -b ",
    "curl -b a",
    "echo a | sudo -a ",
    "authorization: a a=",
    "password is ",
    "password a1b2c3 ",
    "password(",
    "password[a]: ",
    "key: ",
    "key for a: ",
    "code:",
    "A_KEY:",
    "pw:",
    "admin:",
    "admin / ",
    "basic auth a:",
    "a:b@c.d",
    "http -a a:",
    "bundle config a.b a:",
    "composer x-token.a ",
    "smbclient //a ",
    "isql a b ",
    "send \"",
    "\"a\" \"",
    "x-a-verify: ",
    "password:[hidden],",
    "00aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "s.aaaaaaaaaaaaaaaaaaaaaaaa",
    "echo a \\\n",
    "password=a;b,c&",
    "password=;a",
    "password: a\"b'",
    "password: a b ",
    "\npassword=\"a\"b",
    "cookie: \"",
    "://a:b'@",
    "u:a'b@tcp(",
    "\\npassword: a b ",
    "-e 'DB_PASSWORD=a b' ",
    ";Password=a b",
    "password: mysql ",
    "password=aB3aB3aB3aB3aB3aB3= ",
    "bearer:=",
    "@ 'a:b://",
];

/// Each of the parts, many times. `start` stands once in front of them.
fn check_all(start: &str) {
    let hider = Hider::new(Vec::new()).unwrap();
    let mut total = Duration::ZERO;
    for part in REPEATED {
        let text = format!("{start}{}", part.repeat((1 << 16) / part.len()));
        // Another program can make one try slow, so the fastest of a few counts.
        let mut best = Duration::MAX;
        for _ in 0..3 {
            let started = Instant::now();
            hider.text(&text);
            best = best.min(started.elapsed());
            if best < Duration::from_millis(500) {
                break;
            }
        }
        assert!(best < Duration::from_secs(4), "{part}: {best:?}");
        total += best;
    }
    assert!(total < Duration::from_secs(20), "{total:?}");
}

#[test]
fn a_long_text_does_not_take_long() {
    check_all("");
}

#[test]
fn one_sign_that_is_not_ascii_does_not_make_a_long_text_slow() {
    check_all("\u{e9} ");
}

/// Ordinary text in any language takes about as long as in English. With a search that knows the
/// edges of words in all languages, it was 50 to 150 times slower.
#[test]
fn the_language_of_a_text_makes_little_difference() {
    let hider = Hider::new(Vec::new()).unwrap();
    let time = |part: &str| {
        let text = part.repeat((1 << 18) / part.len());
        let tries = (0..5).map(|_| {
            let started = Instant::now();
            assert_eq!(hider.text(&text).as_str(), text);
            started.elapsed()
        });
        tries.min().unwrap()
    };
    let english = time("Reads the orders of the shop and sends them to the store. ");
    for part in [
        "Reads the orders of the caf\u{e9} and sends them to the store. ",
        "\u{427}\u{438}\u{442}\u{430}\u{435}\u{442} \u{437}\u{430}\u{43a}\u{430}\u{437}\u{44b} \u{43c}\u{430}\u{433}\u{430}\u{437}\u{438}\u{43d}\u{430}. ",
        "\u{6ce8}\u{6587}\u{3092}\u{8aad}\u{307f}\u{307e}\u{3059}\u{3002}",
    ] {
        let other = time(part);
        let limit = english * 15 + Duration::from_millis(50);
        assert!(other < limit, "{part}: {other:?}, in English {english:?}");
    }
}
