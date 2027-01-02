//! Everything specific to AWS: call plan, allowlist, signing, sending and reading responses.

mod access;
mod allowlist;
mod client;
mod collect;
mod format;
mod links;
mod login;
mod missing;
mod regions;
mod rules;

pub use allowlist::{Allowlist, AllowlistError, Refused};
pub use client::{
    CallError, Certificates, Client, Endpoint, EndpointError, RegionError, Sent, check_region_name,
};
pub use collect::{CollectError, Progress, Strict, Sync, asked_once, planned_calls};
pub use login::{
    DEFAULT, Keys, Login, LoginError, Profile, START_REGION, is_login_named, left_out_profiles,
    login_without_profile, profiles, quote,
};
pub use regions::{LookError, Regions};
pub use rules::{Plan, RuleError, Service, available_services, read_only_policies};
