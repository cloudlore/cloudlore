//! Keys with a recognizable format, private keys, and hashes of passwords.

use crate::hide::HIDDEN;

pub(super) const FORMATS: &[(&str, &str)] = &[
    // AWS access keys. The secret half has no name of its own, so only the ID close by tells.
    // What stands between them can end in a code, such as `\n` or `%3A`.
    (
        concat!(
            r"(?s)(?:AKIA|ASIA)[A-Z0-9]{16}((?:[/+]{1,3}|[^A-Za-z0-9/+](?:.{0,60}?(?:[^A-Za-z0-9/+]|\\[nrt]|%[0-9A-F]{2})|[nrt]|[0-9A-F]{2})?))",
            r"(?:[A-Za-z0-9/+]|%(?i:2[bf])){40}([^A-Za-z0-9/+]|\z)"
        ),
        "[hidden]${1}[hidden]${2}",
    ),
    (
        concat!(
            r"(?s)(^|[^A-Za-z0-9/+]|\\[nrt])(?:[A-Za-z0-9/+]|%(?i:2[bf])){40}",
            r"([/+]{1,3}|[^A-Za-z0-9/+](?:.{0,60}?[^A-Za-z0-9])?|[^A-Za-z0-9/+][nrt]|%[0-9A-F]{2})(?:AKIA|ASIA)[A-Z0-9]{16}"
        ),
        "${1}[hidden]${2}[hidden]",
    ),
    (r"(?:AKIA|ASIA)[A-Z0-9]{16}", HIDDEN),
    // The session tokens that belong to such keys, and keys for Bedrock
    (
        r"\b(?:IQoJb3JpZ2lu|FwoGZXIvYXdz|FQoGZXIvYXdz)[A-Za-z0-9+/=_%-]{20,}",
        HIDDEN,
    ),
    (r"\bABSK[A-Za-z0-9+/=]{30,}", HIDDEN),
    (r"\bbedrock-api-key-[A-Za-z0-9+/=_-]{20,}", HIDDEN),
    // Private keys, including ones that are cut off
    (
        r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|\z)",
        HIDDEN,
    ),
    (r"(?s)(\bPrivate-Lines: ).*", "${1}[hidden]"),
    // GitHub
    (r"gh[pousr]_[A-Za-z0-9]{36,}", HIDDEN),
    (r"github_pat_[A-Za-z0-9_]{22,}", HIDDEN),
    // Slack
    (r"(?:xox[a-z]|xapp)-[A-Za-z0-9-]{10,}", HIDDEN),
    // Stripe
    (r"[sr]k_(?:live|test)_[A-Za-z0-9]{16,}", HIDDEN),
    (r"whsec_[A-Za-z0-9+/=]{16,}", HIDDEN),
    // OpenAI, Anthropic and others. Without a known word, only a long run of letters and digits
    // counts, because a queue can be called `sk-payments-dead-letters`.
    (
        r"\bsk-(?:(?:proj|ant|svcacct|admin|or-v1|lf)-[A-Za-z0-9_-]{16,}|[A-Za-z0-9]{32,})",
        HIDDEN,
    ),
    // GitLab, npm, PyPI, Docker, Hugging Face, DigitalOcean, Shopify, Grafana, SendGrid, Vault
    (
        r"\bgl(?:pat|dt|rt|cbt|ptt|ft|soat|agent|imt|ffct|oas)-[A-Za-z0-9_-]{16,}",
        HIDDEN,
    ),
    (r"\bnpm_[A-Za-z0-9]{30,}", HIDDEN),
    (r"\bpypi-[A-Za-z0-9_-]{40,}", HIDDEN),
    (r"\bdckr_[op]at_[A-Za-z0-9_-]{16,}", HIDDEN),
    (r"\bhf_[A-Za-z0-9]{30,}", HIDDEN),
    (r"\bdo[opr]_v1_[a-f0-9]{32,}", HIDDEN),
    (r"\bshp(?:at|ca|pa|ss)_[A-Fa-f0-9]{32,}", HIDDEN),
    (r"\bgl(?:sa|c)_[A-Za-z0-9+/=_]{32,}", HIDDEN),
    (r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}", HIDDEN),
    (r"\bhv[sbr]\.[A-Za-z0-9_-]{20,}", HIDDEN),
    // Google
    (r"AIza[A-Za-z0-9_-]{35}", HIDDEN),
    (r"\bya29\.[A-Za-z0-9_-]{20,}", HIDDEN),
    (r"\bGOCSPX-[A-Za-z0-9_-]{20,}", HIDDEN),
    (
        r"(^|[^A-Za-z0-9_/.-])(?:1//|4/0A)[A-Za-z0-9_-]{30,}",
        "${1}[hidden]",
    ),
    // Atlassian, New Relic, Databricks, Linear, Sentry
    (r"\bAT[A-Z]TT3[A-Za-z0-9_=-]{20,}", HIDDEN),
    (r"\bATBB[A-Za-z0-9]{28,}", HIDDEN),
    (r"\bNR(?:AK|AL|AA|II|IQ|JS|RA)-[A-Za-z0-9_-]{16,}", HIDDEN),
    (r"\b[A-Za-z0-9]{30,}NRAL\b", HIDDEN),
    (r"\b(?:dapi|dose)[a-f0-9]{32,}(?:-[0-9]+)?", HIDDEN),
    (r"\blin_(?:api|oauth|wh)_[A-Za-z0-9]{20,}", HIDDEN),
    (r"\bsntry[a-z]_[A-Za-z0-9+/=_-]{20,}", HIDDEN),
    // Tailscale, Doppler, PlanetScale, Terraform, Notion, age, Pulumi, Supabase and Telegram name
    // these in their own documentation.
    (
        r"\btskey-(?:[a-z]+-)?[A-Za-z0-9]{6,}(?:-[A-Za-z0-9]{16,})?",
        HIDDEN,
    ),
    (
        r"\bdp\.(?:ct|pt|sa|said|scim|audit|st(?:\.[a-z0-9_-]{2,35})?)\.[A-Za-z0-9]{40,}",
        HIDDEN,
    ),
    (r"\bpscale_[a-z]+_[A-Za-z0-9_.=-]{30,}", HIDDEN),
    (r"\b[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_=-]{40,}", HIDDEN),
    (r"\bntn_[A-Za-z0-9]{30,}", HIDDEN),
    (r"(?i)\bAGE-SECRET-KEY-(?:PQ-)?1[A-Z0-9]{40,}", HIDDEN),
    (r"\bpul-[a-f0-9]{40}", HIDDEN),
    (r"\bsbp_(?:[a-z]+_)?[A-Za-z0-9]{32,}", HIDDEN),
    (r"\bsb_secret_[A-Za-z0-9_-]{20,}", HIDDEN),
    (
        r"\b[0-9]{6,10}:(?:AA[A-Za-z0-9_-]{33}|[A-Za-z0-9_-]{35}\b)",
        HIDDEN,
    ),
    // Resend, Asana, Dropbox and Okta
    (r"\bre_[A-Za-z0-9]{6,12}_[A-Za-z0-9]{18,}", HIDDEN),
    (r"\b[0-9]/[0-9]{10,}(?:/[0-9]+)?:[0-9a-f]{32}\b", HIDDEN),
    (r"\bsl\.(?:[a-z]\.)?[A-Za-z0-9_-]{60,}", HIDDEN),
    (
        r"(?P<start>(?:^|[^A-Za-z0-9_./+-]))(?P<odd>00[A-Za-z0-9][A-Za-z0-9_-]{39})\b",
        "${start}[hidden]",
    ),
    // Vault before version 1.10
    (
        r"(?P<start>(?:^|[^A-Za-z0-9_.-])[sbr]\.)(?P<odd>[A-Za-z0-9]{24})(?:\.[A-Za-z0-9]{5})?\b",
        "${start}[hidden]",
    ),
    // Groq and Postman. Only others describe these.
    (r"\bgsk_[A-Za-z0-9]{40,}", HIDDEN),
    (r"\bPMAK-[a-f0-9]{24}-[a-f0-9]{30,}", HIDDEN),
    // Twilio, Mailgun, Square, Brevo, Figma, Replicate, xAI, Perplexity, NVIDIA, CircleCI, Dynatrace,
    // RubyGems, NuGet, Artifactory, HubSpot and bots of Discord
    (r"\bSK[0-9a-f]{32}\b", HIDDEN),
    (r"\bkey-[0-9a-f]{32}\b", HIDDEN),
    (r"\bsq0[a-z]{3}-[A-Za-z0-9_-]{22,}", HIDDEN),
    (r"\bxkeysib-[A-Za-z0-9-]{20,}", HIDDEN),
    (r"\bfigd_[A-Za-z0-9_-]{20,}", HIDDEN),
    (r"\br8_[A-Za-z0-9]{37}\b", HIDDEN),
    (r"\b(?:xai|pplx)-[A-Za-z0-9]{40,}", HIDDEN),
    (r"\bnvapi-[A-Za-z0-9_-]{40,}", HIDDEN),
    (r"\bCCI(?:PAT|PRJ)_[A-Za-z0-9_]{30,}", HIDDEN),
    (r"\bdt0[a-z][0-9]{2}\.[A-Z0-9]{24}\.[A-Z0-9]{64}", HIDDEN),
    (r"\brubygems_[a-f0-9]{48}", HIDDEN),
    (r"\boy2[a-z0-9]{43}\b", HIDDEN),
    (r"\bAKC[A-Za-z0-9]{60,}", HIDDEN),
    (r"\bpat-(?:na|eu|ap)[0-9]-[a-f0-9-]{36}", HIDDEN),
    // Sonar, 1Password, Pinecone, Mapbox and Buildkite
    (r"\bsq[upa]_[a-f0-9]{40}\b", HIDDEN),
    (r"\bops_eyJ[A-Za-z0-9_=+/-]{100,}", HIDDEN),
    (r"\bpcsk_[A-Za-z0-9]{4,}_[A-Za-z0-9]{40,}", HIDDEN),
    (r"\bsk\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{16,}", HIDDEN),
    (r"\bbk[a-z]{2}_[a-f0-9]{40,}", HIDDEN),
    // Square, Mailchimp, Mailgun, Heroku, Artifactory, Azure, PostHog, Airtable, Render, Netlify, Fly
    // and LangSmith
    (r"\bEAAA[A-Za-z0-9_-]{60}", HIDDEN),
    (r"\b[0-9a-f]{32}-us[0-9]{1,2}\b", HIDDEN),
    (r"\b[0-9a-f]{32}-[0-9a-f]{8}-[0-9a-f]{8}\b", HIDDEN),
    (r"\bHRKU-[A-Za-z0-9_-]{36,}", HIDDEN),
    (r"\bcmVmdGtu[A-Za-z0-9]{56}", HIDDEN),
    (
        r"(^|[^A-Za-z0-9_~.-])[A-Za-z0-9_~.-]{3}[0-9]Q~[A-Za-z0-9_~.-]{31,34}",
        "${1}[hidden]",
    ),
    (r"\bphx_[A-Za-z0-9]{40,}", HIDDEN),
    (r"\bpat[A-Za-z0-9]{14}\.[0-9a-f]{64}", HIDDEN),
    (r"\brnd_[A-Za-z0-9]{28,}", HIDDEN),
    (r"\bnfp_[A-Za-z0-9]{36,}", HIDDEN),
    (r"\bfm2_[A-Za-z0-9+/=]{40,}", HIDDEN),
    (r"\blsv2_[a-z]{2}_[0-9a-f]{32}_[0-9a-f]{10}", HIDDEN),
    // The first part is a number in base64.
    (
        r"\b(?:[MNO][DTjz][AEIMQUYcgk][0-5w-z]){5,}[A-Za-z0-9_-]{0,8}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}",
        HIDDEN,
    ),
    // Hashes of passwords, which can be tried out: crypt, argon2, Django, PostgreSQL, LDAP and MySQL.
    // Docker Compose writes every `$` twice.
    (r"\$+(?:apr1|1)\$+[^$\s]{1,16}\$+[A-Za-z0-9./]{22}", HIDDEN),
    (r"\$+2[abxy]\$+[0-9]{2}\$+[A-Za-z0-9./]{53}", HIDDEN),
    (
        r"\$+[56]\$+(?:rounds=[0-9]+\$+)?[^$\s]{1,16}\$+[A-Za-z0-9./]{43,86}",
        HIDDEN,
    ),
    (
        r"\$+(?:y|gy|7)\$+[A-Za-z0-9./]+\$+[A-Za-z0-9./]{1,86}\$+[A-Za-z0-9./]{43}",
        HIDDEN,
    ),
    (
        r"\$+argon2(?:id|i|d)\$+(?:v=[0-9]+\$+)?m=[0-9a-z=,]+\$+[A-Za-z0-9+/]+\$+[A-Za-z0-9+/]{16,}",
        HIDDEN,
    ),
    (
        r"\bpbkdf2_sha[0-9]+\$+[0-9]+\$+[^$\s]+\$+[A-Za-z0-9+/=]{20,}",
        HIDDEN,
    ),
    (
        r"\bSCRAM-SHA-(?:1|256)\$+[0-9]+:[A-Za-z0-9+/=]+\$+[A-Za-z0-9+/=:]{20,}",
        HIDDEN,
    ),
    (r"\{S?(?:SHA|MD5)[0-9]*\}[A-Za-z0-9+/=]{20,}", HIDDEN),
    (r"\*[0-9A-F]{40}\b", HIDDEN),
    (
        r#"(?i)(\bbasic-?auth\.users\s*[:=]\s*\\*["']?)[^\s"'\\]+"#,
        "${1}[hidden]",
    ),
];
