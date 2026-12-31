//! What the last review before 0.1.0 found.

/// `@` stands for the secret, and `@@` for the secret followed by an `@`.
pub(crate) const REVIEWED_THRICE: &[&str] = &[
    // Labels with brackets, an apostrophe or a colon in them
    "password for bob (admin): @",
    "password for bob (the admin) on db: @",
    "password for user's db: @",
    "token for https://x.example.com: @",
    "password for db1:5432: @",
    // Marks and quotes around the value
    "password is **@**",
    "password is “@”",
    "the password is ‘@’.",
    "password “@”",
    // Names
    "BINDPW=@",
    "bindpw @",
    "rootbindpw @",
    "MASTERPASS=@",
    "ELASTICPASS=@",
    "KIBANAPASS: @",
    "<entry key=\"password\">@</entry>",
    "config.set(\"password\", \"@\")",
    "props.put('db.password', '@')",
    // Kubernetes
    "stringData:\n  foo: @",
    "kind: Secret\nstringData:\n  user: bob\n  foo: \"@\"\ntype: Opaque",
    // The end of a value behind a sign
    "password is ab1cde=@",
    "password is Ab1cde)@",
    "password is Ab1cde{@",
    "Login: admin, Password: Ab1cde;@",
    // A sign inside of a value
    "password is ab*@",
    "password @*2Lp9Xw",
    "the root password is **ab*@**",
    "password is ab=@",
    "password is a1{@",
    "password is @=2Lp9Xw:b1",
    // The same in other places
    "password for bob (role: admin): @",
    "password for the users' db: @",
    "password for db1:5432 = @",
    "**password** **@**",
    "password is «@»",
    "Passwort ist „@“",
    "<entry key=\"password\"><![CDATA[@]]></entry>",
    "<password><![CDATA[@]]></password>",
    "stringData: # x\n  foo: @",
    "\"stringData\":\n  foo: @",
    "- stringData:\n    foo: @",
    "kind: Secret\nstringData: {foo: @}",
    // A path in the address of a token
    "TOKEN_URL=https://x.example.com/v1/AbCdEfGhIjKlMnOpQrStUvWx@",
];
