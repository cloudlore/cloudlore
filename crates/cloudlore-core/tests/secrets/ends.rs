//! Where a value ends that has quotes, commas or spaces in it.

use cloudlore_core::Hider;

const LETTERS: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

/// Numbers that look random and are the same in every run.
struct Random(u64);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % u64::try_from(limit).unwrap()).unwrap()
    }

    fn password(&mut self, signs: &[char], length: usize) -> String {
        (0..length)
            .map(|_| signs[self.below(signs.len())])
            .collect()
    }
}

/// Whether eight signs in a row of this password are in the text.
fn stays(password: &str, text: &str) -> bool {
    let signs: Vec<char> = password.chars().collect();
    signs
        .windows(8)
        .any(|part| text.contains(&part.iter().collect::<String>()))
}

/// Secrets Manager makes such passwords: 32 letters, numbers and signs.
#[test]
fn hardly_anything_stays_of_a_random_password_with_any_signs() {
    let hider = Hider::new(Vec::new()).unwrap();
    let mut random = Random(0x2545_F491_4F6C_DD1D);
    let all: Vec<char> = LETTERS
        .chars()
        .chain("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~".chars())
        .collect();
    // What RDS allows
    let rds: Vec<char> = all
        .iter()
        .copied()
        .filter(|c| !"/@\"".contains(*c))
        .collect();
    let few: Vec<char> = LETTERS.chars().chain("!#$%^&*".chars()).collect();
    for form in [
        "DB_HOST=h\nDB_PASSWORD={}\nDB_PORT=1",
        "db:\n  password: {}\n  port: 1",
        "Server=h;User Id=a;Password={};Database=d",
    ] {
        for (signs, length) in [(&all, 32), (&rds, 32), (&few, 20)] {
            let mut left = Vec::new();
            for _ in 0..300 {
                let password = random.password(signs, length);
                let text = form.replace("{}", &password);
                let hidden = hider.text(&text).as_str().to_owned();
                if stays(&password, &hidden) {
                    left.push((text, hidden));
                }
            }
            // `a;port=80` can be a password too, so those stay that look like one more setting.
            assert!(left.len() < 6, "{} stay, as in {left:#?}", left.len());
        }
    }
}

/// `{q}` is a quote, and the other kind of quote is in the password.
#[test]
fn a_quote_of_the_other_kind_does_not_end_a_value() {
    let hider = Hider::new(Vec::new()).unwrap();
    for form in [
        "curl -H {q}x-api-key: {s}{q} https://x",
        "curl -H {q}Authorization: {s}{q} https://x",
        "curl -H {q}Authorization: Bearer {s}{q} https://x",
        "curl -H {q}Authorization: Bearer {s}{q}",
        "Authorization: Bearer {q}{s}{q}",
        "curl --header {q}PRIVATE-TOKEN: {s}{q} https://x",
        "curl -H {q}Cookie: a={s}{q} https://x",
        "curl -u {q}bob:{s}{q} https://x",
        "- name: DB_PASSWORD\n  value: {q}{s}{q}",
        "password: {q}{s}{q}",
        "DB_PASSWORD={q}{s}{q}",
        "app --password {q}{s}{q}",
        "app --password={q}{s}{q}",
        "app {q}--password={s}{q}",
        "redis-cli -a {q}{s}{q} ping",
        "mysql -p{q}{s}{q} db",
        "sshpass -p {q}{s}{q} ssh h",
        "setenv({q}DB_PASSWORD{q}, {q}{s}{q})",
        "os.getenv({q}DB_PASSWORD{q}, {q}{s}{q})",
        "os.environ[{q}DB_PASSWORD{q}] = {q}{s}{q}",
        "CREATE USER a IDENTIFIED BY {q}{s}{q}",
        "ALTER USER a WITH PASSWORD {q}{s}{q}",
        "SET PASSWORD FOR a = {q}{s}{q}",
        "docker run -e {q}DB_PASSWORD={s}{q} x",
        "kubectl create secret generic x --from-literal={q}a={s}{q}",
        "kubectl create secret generic x --from-literal=a={q}{s}{q}",
        "<add key=\"DbPassword\" value={q}{s}{q}/>",
        "echo {q}{s}{q} | docker login --password-stdin",
        "psql {q}postgres://u:{s}@h/db{q}",
        "{q}Server=x;Password={s};Database=y{q}",
        "psql {q}host=x password={s} dbname=y{q}",
        "ConvertTo-SecureString {q}{s}{q} -AsPlainText",
        "process.env.DB_PASSWORD || {q}{s}{q}",
        "DB_PASSWORD={s}",
        "password: {s}",
        "password: {s}, and more",
    ] {
        for (quote, password) in [
            ("\"", "ab'cdEF12345"),
            ("'", "ab\"cdEF12345"),
            ("\"", "'abcdEF12345"),
            ("'", "\"abcdEF12345"),
        ] {
            let text = form.replace("{q}", quote).replace("{s}", password);
            let hidden = hider.text(&text);
            assert!(!hidden.as_str().contains("F12345"), "{text} -> {hidden:?}");
        }
    }
}

#[test]
fn a_password_in_an_address_can_have_any_sign() {
    let hider = Hider::new(Vec::new()).unwrap();
    for sign in "!#$%&'()*+,;:=?@/[]{}|\\^`<>\"~-_.".chars() {
        for form in [
            "postgres://u:ab{}cdEF12345@h/db",
            "DATABASE_URL=postgres://u:ab{}cdEF12345@db.example.com:5432/db",
            "https://u:{}abcdEF12345@h/x",
            "redis://:ab{}cdEF12345@h:6379/0",
            "url: \"postgres://u:ab{}cdEF12345@h/db\"",
            "u:ab{}cdEF12345@tcp(h:3306)/db",
        ] {
            // This quote closes the address.
            if sign == '"' && form.contains('"') {
                continue;
            }
            let text = form.replace("{}", &sign.to_string());
            let hidden = hider.text(&text);
            assert!(!hidden.as_str().contains("EF12345"), "{text} -> {hidden:?}");
        }
    }
}

#[test]
fn what_stands_behind_such_a_value_stays() {
    let hider = Hider::new(Vec::new()).unwrap();
    for (text, wanted) in [
        ("password=ab'cdEF12345,host=db", "password=[hidden],host=db"),
        (
            "https://h/?password=ab&user=ann",
            "https://h/?password=[hidden]&user=ann",
        ),
        (
            "https://h/?password=ab%2F20150830&X-Amz-Date=20150830T123600Z&X-Amz-Expires=3600",
            "https://h/?password=[hidden]&X-Amz-Date=20150830T123600Z&X-Amz-Expires=3600",
        ),
        ("ann@example.com https://", "ann@example.com https://"),
        ("password=,host=db", "password=,host=db"),
        (
            "https://h/?password=&user=ann",
            "https://h/?password=&user=ann",
        ),
        (
            "Server=h;Password=ab,cdEF12345;Database=d",
            "Server=h;Password=[hidden];Database=d",
        ),
        (
            "DB_PASSWORD=\"ab\"cdEF12345 run",
            "DB_PASSWORD=\"[hidden]\" run",
        ),
        (
            "curl -H 'x-api-key: ab\"cd' 'https://h/a?b=\"c\"'",
            "curl -H 'x-api-key: [hidden]' 'https://h/a?b=\"c\"'",
        ),
        (
            "variable \"db_password\" { default = \"ab'cdEF12345\" }",
            "variable \"db_password\" { default = \"[hidden]\" }",
        ),
        (
            "echo 'password: x' 'it' \"is\" here",
            "echo 'password: [hidden]' 'it' \"is\" here",
        ),
    ] {
        assert_eq!(hider.text(text).as_str(), wanted);
    }
}

/// A name, a sign and nothing else on the line, so all of it is the password.
#[test]
fn a_password_of_several_words_is_hidden_as_a_whole() {
    let hider = Hider::new(Vec::new()).unwrap();
    for (text, wanted) in [
        ("DB password: @", "DB password: [hidden]"),
        ("Passphrase: @", "Passphrase: [hidden]"),
        (
            "db:\n  password: @\n  port: 1",
            "db:\n  password: [hidden]\n  port: 1",
        ),
        (
            "[db]\npassword = @\nport = 1",
            "[db]\npassword = [hidden]\nport = 1",
        ),
        (
            "DB_PASSWORD=@\nDB_PORT=1",
            "DB_PASSWORD=[hidden]\nDB_PORT=1",
        ),
        ("export DB_PASSWORD=@", "export DB_PASSWORD=[hidden]"),
        ("- **Admin password:** @", "- **Admin password:** [hidden]"),
        (
            "Host: h\\nPassword: @\\nPort: 1",
            "Host: h\\nPassword: [hidden]\\nPort: 1",
        ),
        (
            "'Password: @' is in the wiki",
            "'Password: [hidden]' is in the wiki",
        ),
        ("password: @ user: ann", "password: [hidden] user: ann"),
        ("password: @ user=ann", "password: [hidden] user=ann"),
        ("password: @ | port: 1", "password: [hidden] | port: 1"),
        ("<p>Password: @ </p>", "<p>Password: [hidden] </p>"),
        ("Passwort: @", "Passwort: [hidden]"),
        // One argument of a command, and one of several settings
        (
            "docker run -e 'DB_PASSWORD=@' -e A=b nginx",
            "docker run -e 'DB_PASSWORD=[hidden]' -e A=b nginx",
        ),
        (
            "terraform apply -var \"db_password=@\" -var a=b",
            "terraform apply -var \"db_password=[hidden]\" -var a=b",
        ),
        (
            "Server=h;Password=@;Database=d",
            "Server=h;Password=[hidden];Database=d",
        ),
        (
            "c=\"Server=h;Password=@\" run",
            "c=\"Server=h;Password=[hidden]\" run",
        ),
        ("Password=@;Server=h", "Password=[hidden];Server=h"),
        ("hasło: @", "hasło: [hidden]"),
    ] {
        let text = text.replace('@', "correct horse battery staple");
        assert_eq!(hider.text(&text).as_str(), wanted);
    }
}

#[test]
fn a_command_or_a_sentence_behind_a_password_stays() {
    let hider = Hider::new(Vec::new()).unwrap();
    for (text, wanted) in [
        (
            "PGPASSWORD=Zq7mRk2Lp9Xw psql -h db -U ann",
            "PGPASSWORD=[hidden] psql -h db -U ann",
        ),
        (
            "TF_VAR_db_password=Zq7mRk2Lp9Xw terraform apply",
            "TF_VAR_db_password=[hidden] terraform apply",
        ),
        (
            "DB_PASSWORD=Zq7mRk2Lp9Xw ./run.sh all",
            "DB_PASSWORD=[hidden] ./run.sh all",
        ),
        (
            "DB_PASSWORD=Zq7mRk2Lp9Xw PORT=80 run",
            "DB_PASSWORD=[hidden] PORT=80 run",
        ),
        (
            "host=h password=Zq7mRk2Lp9Xw dbname=x",
            "host=h password=[hidden] dbname=x",
        ),
        (
            "app --password=Zq7mRk2Lp9Xw start the app",
            "app --password=[hidden] start the app",
        ),
        (
            "A=1;DB_PASSWORD=Zq7mRk2Lp9Xw ./run.sh all; ls",
            "A=1;DB_PASSWORD=[hidden] ./run.sh all; ls",
        ),
        (
            "bash -c \"DB_PASSWORD=Zq7mRk2Lp9Xw npm start\"",
            "bash -c \"DB_PASSWORD=[hidden] npm start\"",
        ),
        // A key in base64 ends in a `=`, and is no name with a value behind it.
        (
            "docker run -e API_KEY=Zq7mRk2Lp9XwZq7mRk2Lp9XwZq7mRk2Lp9XwZq7mRk2= -e A=b nginx",
            "docker run -e API_KEY=[hidden] -e A=b nginx",
        ),
        (
            "API_KEY=Zq7mRk2Lp9XwZq7mRk2Lp9== /opt/run.sh --all",
            "API_KEY=[hidden] /opt/run.sh --all",
        ),
        (
            "Credentials: see the page about access on the wiki",
            "Credentials: [hidden] the page about access on the wiki",
        ),
        (
            "token: Zq7mRk2Lp9Xw is for the build",
            "token: [hidden] is for the build",
        ),
    ] {
        assert_eq!(hider.text(text).as_str(), wanted);
    }
}

/// Such a value is a secret, also if it ends like a name that has one behind it.
#[test]
fn a_secret_that_ends_like_a_name_is_hidden() {
    let hider = Hider::new(Vec::new()).unwrap();
    let mut random = Random(0x9E37_79B9_7F4A_7C15);
    let letters: Vec<char> = LETTERS.chars().collect();
    for end in [
        "pw=", "Pw=", "PW=", "Key=", "pass=", "auth=", "pw==", "token=",
    ] {
        for form in [
            "password: {}\nport: 1",
            "ENCRYPTION_KEY={}\nPORT=1",
            "secret_key = \"{}\"\nport = 1",
            "app --api-key {} --port 1",
            "the secret key is {} for now",
        ] {
            let key = random.password(&letters, 44 - end.len()) + end;
            let hidden = hider.text(&form.replace("{}", &key)).as_str().to_owned();
            assert!(!stays(&key, &hidden), "{form} {key} -> {hidden}");
        }
    }
    for text in [
        "login ann, password Summer24pass: ask Bob",
        "the password is Secret2024: for all",
        "password: {#Zq7mRk2Lp9Xw",
        "DB_PASSWORD={#,Zq7mRk2Lp9Xw",
    ] {
        let hidden = hider.text(text).as_str().to_owned();
        for secret in ["Summer24", "Secret2024", "Lp9Xw"] {
            assert!(!hidden.contains(secret), "{text} -> {hidden}");
        }
    }
}

/// The ways of code to write a name and its value.
#[test]
fn a_header_in_code_is_hidden() {
    let hider = Hider::new(Vec::new()).unwrap();
    for (text, wanted) in [
        (
            "'Authorization' => 'ApiKey Zq7mRk2Lp9Xw', 'a' => 'b'",
            "'Authorization' => 'ApiKey [hidden]', 'a' => 'b'",
        ),
        (
            "\"Authorization\" => \"Zq7mRk2Lp9Xw\"",
            "\"Authorization\" => \"[hidden]\"",
        ),
        (
            "authorization := \"Basic Zq7mRk2Lp9Xw\"",
            "authorization := \"Basic [hidden]\"",
        ),
        (
            "if (authorization === \"Basic Zq7mRk2Lp9Xw\") {",
            "if (authorization === \"Basic [hidden]\") {",
        ),
        ("Authorization:=Zq7mRk2Lp9Xw", "Authorization:=[hidden]"),
        (
            "if authorization == nil { return }",
            "if authorization == nil { return }",
        ),
        (
            "if (authorization == \"\") {",
            "if (authorization == \"\") {",
        ),
    ] {
        assert_eq!(hider.text(text).as_str(), wanted);
    }
}

/// On a line of its own, all words are the password, also if the first one could be a setting.
#[test]
fn a_password_can_start_with_a_word_of_settings() {
    let hider = Hider::new(Vec::new()).unwrap();
    for (text, wanted) in [
        ("password: true horse battery", "password: [hidden]"),
        (
            "password: none Zq7mRk2Lp9Xw\nuser: ann",
            "password: [hidden]\nuser: ann",
        ),
        ("Password: null and void", "Password: [hidden]"),
        ("password: none", "password: none"),
        ("password: none\nuser: ann", "password: none\nuser: ann"),
        (
            "password: true # from the form",
            "password: true # from the form",
        ),
        ("password: none, user: ann", "password: none, user: ann"),
        ("password: none user: ann", "password: none user: ann"),
        ("password: none user=ann", "password: none user=ann"),
    ] {
        assert_eq!(hider.text(text).as_str(), wanted);
    }
}
