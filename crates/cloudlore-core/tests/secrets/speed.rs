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
];

#[test]
fn a_long_text_does_not_take_long() {
    let hider = Hider::new(Vec::new()).unwrap();
    let mut total = Duration::ZERO;
    for part in REPEATED {
        let text = part.repeat((1 << 16) / part.len());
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
