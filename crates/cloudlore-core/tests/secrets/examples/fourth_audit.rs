//! What the third audit found, with the texts close to it.

/// `@` stands for the secret, and `@@` for the secret followed by an `@`.
pub(crate) const AUDITED_THRICE: &[&str] = &[
    // `key` is a part of the name, not the value
    "secret key @",
    "new secret key @",
    "the secret key \"@\" is for the shop",
    "secret key value @",
    "client secret value @",
    "token value @",
    // Names that end in `tokens` or `credentials`
    "creds: admin / @",
    "tokens:@",
    "a tokens:ci=@",
    "user-credentials: admin / @",
    "db_passwords: admin/@",
    "app.tokens=ci:@",
    "my-tokens:ci/@",
    // A secret word in front of the name that counts
    "# db password\n\"password\": \"@\"",
    "// the password\n'api_key': '@'",
    "config = {\n  # database password\n  'password': '@',\n}",
    "the password 'api_key': '@'",
    "identified by \"password\": \"@\"",
    "PSK\n\"password\": \"@\"",
    "# the session_token\n\"jwt\": \"@\"",
    "set -ex\n\ndb_password = '@'",
    "set -ex\ntoken = \"@\"",
    "setenv apiKey = '@'",
    "authorization:\n  api_key: @\n",
    "authorization:\n  first: @\n",
    "proxy-authorization:\n  - \"@\"\n",
    "authorization: {api_key: @}",
    "Authorization:\napi_key: @",
    "Authorization:\ncurl -u bob:@",
    "pwd: --password @",
    "token: --api-key @",
    "Authorization:\nsshpass -p @ ssh x",
    "api key: mysql -u a -p@ db",
    "password: redis-cli -a @ ping",
    "Authorization:\napiKey = '@'",
    "cookie:\napiKey = '@'",
    "cookie:ab apiKey = '@'",
    "cookie: \"password\": \"@\"",
    "requirepass \"password\": \"@\"",
    "api key:\nenv: --password @",
];

/// Texts close to these without a secret.
pub(crate) const ORDINARY_THRICE: &[&str] = &[
    "the secret key is rotated",
    "secret key pair named prod-2024",
    "Use secret key alias/a1b2c3",
    "the secret key rotation runs every night",
    "the token value v2beta1 is new",
    "arn:aws:autoscaling:us-east-1:000000000000:scalingPolicy:5f0c1a2b:resource/dynamodb/table/auth-tokens:policyName/$auth-tokens-scaling-policy",
    "arn:aws:autoscaling:us-east-1:000000000000:scalingPolicy:5f0c1a2b:resource/ecs/service/prod/ApiKeys:policyName/cpuTracking2024a",
    "arn:aws:logs:us-east-1:000000000000:log-group:/aws/lambda/app-secrets:log-stream:x1a2b3c4d",
    "log-group:credentials:log-stream:x1a2b3c4d",
    "000000000000.dkr.ecr.us-east-1.amazonaws.com/auth-tokens:0a1b2c3d4e5f",
];
