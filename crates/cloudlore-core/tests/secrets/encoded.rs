//! Secrets inside base64 and JSON.

use cloudlore_core::Hider;
use serde_json::json;

use crate::{SECRET, base64};

#[test]
fn a_secret_in_base64_is_found_in_the_middle_of_a_text() {
    let hider = Hider::new(Vec::new()).unwrap();
    let json = format!(r#"{{"password":"{SECRET}"}}"#);
    let long = format!("user: ann\nhost: db.example.com\nsize: 100\npassword: {SECRET}\nx: y\n");
    let folded = base64(long.as_bytes());
    let folded = format!("{}\n  {}", &folded[..76], &folded[76..]);
    for code in [
        base64(json.as_bytes()),
        base64(json.as_bytes()).trim_end_matches('=').to_owned(),
        base64(base64(json.as_bytes()).as_bytes()),
        base64(&[
            0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, 75, 76, 74, 6, 0, 1, 2, 3,
        ]),
        // Made on a Mac
        base64(&[
            0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 19, 75, 76, 74, 6, 0, 1, 2, 3,
        ]),
        folded,
    ] {
        let text = format!("echo {code} | base64 -d > /c");
        let wanted = "echo [hidden] | base64 -d > /c";
        assert_eq!(hider.text(&text).as_str(), wanted, "{code}");
    }
    let login = base64(format!("ann:{SECRET}").as_bytes());
    let clean = hider.text(&format!("send 'Basic {login}' to x"));
    assert_eq!(clean.as_str(), "send 'Basic [hidden]' to x");
    // What has no secret stays.
    for plain in [
        "the size is 100 and the color is red",
        "SELECT 1 FROM orders",
    ] {
        let text = format!("echo {} | base64 -d", base64(plain.as_bytes()));
        assert_eq!(hider.text(&text).as_str(), text);
    }
}

/// PowerShell takes a command in UTF-16, and a program can write a few bytes that are no text.
#[test]
fn a_secret_in_base64_is_found_in_other_encodings() {
    let hider = Hider::new(Vec::new()).unwrap();
    let utf16 =
        |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };
    let text = format!("$env:DB_PASSWORD='{SECRET}'; ./run.ps1");
    let latin = [b"caf\xe9 password=", SECRET.as_bytes()].concat();
    for bytes in [
        utf16(&text),
        latin,
        format!("user=ann password={SECRET}\0").into_bytes(),
        format!("\u{1}user=ann\u{2}password={SECRET}").into_bytes(),
    ] {
        let code = base64(&bytes);
        let text = format!("powershell -EncodedCommand {code}");
        let wanted = "powershell -EncodedCommand [hidden]";
        assert_eq!(hider.text(&text).as_str(), wanted, "{code}");
    }
    // What has no secret stays, and so does what is no text.
    let mut picture = format!("password={SECRET}").into_bytes();
    picture.extend((128..=255).chain(0..32));
    for bytes in [utf16("Get-ChildItem -Path C:\\logs"), picture] {
        let text = format!("powershell -EncodedCommand {}", base64(&bytes));
        assert_eq!(hider.text(&text).as_str(), text);
    }
}

/// The next line looks like one more line of base64.
#[test]
fn what_follows_base64_does_not_keep_it_from_being_read() {
    let hider = Hider::new(Vec::new()).unwrap();
    let code = base64(format!("password: {SECRET}{}", " ".repeat(35 + 57)).as_bytes());
    let text = format!("a: |\n  {}\n  {}\nnext: 1", &code[..76], &code[76..]);
    let clean = hider.text(&text);
    assert_eq!(clean.as_str(), "a: |\n  [hidden]\nnext: 1");
}

/// Each round looks at what is inside more than once.
#[test]
fn base64_in_base64_does_not_take_long() {
    let hider = Hider::new(Vec::new()).unwrap();
    let mut text = "hello world, nothing here".to_owned();
    while text.len() < 1 << 16 {
        text = base64(format!(r#"{{"a":"{text}"}}"#).as_bytes());
    }
    let started = std::time::Instant::now();
    assert_eq!(hider.text(&text).as_str(), "[hidden]");
    assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
}

#[test]
fn json_in_a_text_stays_json_and_only_loses_the_secret() {
    let hider = Hider::new(Vec::new()).unwrap();
    for secret in [
        SECRET, "a b @", "a\"@", "a'@", "a\\@", "a,@", "a;@", "a&@", "a\n@", "a}@", "a:@",
        "a\\\"@", "\\@", "\"@\"", "\"\\\"@",
    ] {
        let secret = secret.replace('@', SECRET);
        let mut text = json!({"password": [secret], "port": 80, "keep": "me"}).to_string();
        let mut wanted = json!({"password": ["[hidden]"], "port": 80, "keep": "me"}).to_string();
        for _ in 0..5 {
            assert_eq!(hider.text(&text).as_str(), wanted);
            text = json!({ "x": text }).to_string();
            wanted = json!({ "x": wanted }).to_string();
        }
    }
}

#[test]
fn a_name_that_is_there_twice_hides_nothing_from_the_scan() {
    let hider = Hider::new(Vec::new()).unwrap();
    let clean = hider.text(r#"{"a":"password=Zq7mRk2Lp9Xw","a":"b"}"#);
    assert_eq!(clean.as_str(), r#"{"a":"b"}"#);
}
