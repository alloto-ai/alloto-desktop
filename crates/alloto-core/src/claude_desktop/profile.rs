//! Validation of the active `configLibrary` profile.
//!
//! Claude Desktop keeps one `<id>.json` profile per library entry and points at
//! the active one with `_meta.json`'s `appliedId`. This module accepts only:
//!
//! * a strict `_meta.json` object with exactly one `appliedId`,
//! * an `appliedId` that is a single safe path component,
//! * exactly one matching entry in `entries` (so the profile is registered,
//!   not a dangling or bootstrap id),
//! * a profile whose `inferenceProvider` is `gateway`,
//! * a profile whose `inferenceGatewayBaseUrl` is the documented Alloto
//!   gateway, and
//! * a profile with an `inferenceGatewayApiKey` string.
//!
//! The key string is checked for presence and JSON string shape only. Its
//! bytes are never decoded, copied into an error, or compared with anything.
//!
//! "Managed" and "bootstrap" profiles are refused by the same proof: only a
//! registered active profile with the canonical static gateway fields is
//! accepted, so an official 1P, managed OAuth, or initial bootstrap profile
//! cannot match.

use std::collections::BTreeSet;

use serde_json::Value;

use super::{Error, ErrorCode, json};

/// The documented production gateway. The profile value must match exactly.
pub const ALLOTO_GATEWAY_BASE_URL: &str = "https://api.alloto.ai";

/// The `_meta.json` file name.
pub const META_FILE: &str = "_meta.json";

/// Whether an id is one safe file component when `".json"` is appended.
///
/// Claude Desktop uses UUID-like ids. Restricting the alphabet to ASCII
/// alphanumerics, `-`, and `_` guarantees the profile path cannot escape the
/// library directory or alias `_meta.json`.
pub fn valid_profile_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id != "."
        && id != ".."
        && id != "_meta"
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// Validate the active profile and return its id.
///
/// This is a pure in-memory check. The caller is still responsible for opening
/// `<id>.json` inside the same directory without following links.
pub fn validate_active_profile(meta: &[u8], profile: &[u8]) -> Result<String, Error> {
    let id = parse_meta(meta)?;
    validate_profile(profile)?;
    Ok(id)
}

pub(crate) fn parse_meta(meta: &[u8]) -> Result<String, Error> {
    let value = json::parse_strict_value(meta)?;
    let object = value
        .as_object()
        .ok_or(Error::new(ErrorCode::InvalidMeta))?;
    let applied = object
        .get("appliedId")
        .and_then(Value::as_str)
        .ok_or(Error::new(ErrorCode::MissingAppliedProfile))?;
    if !valid_profile_id(applied) {
        return Err(Error::new(ErrorCode::InvalidProfileId));
    }
    let entries = object
        .get("entries")
        .and_then(Value::as_array)
        .ok_or(Error::new(ErrorCode::AmbiguousProfile))?;
    let mut seen = BTreeSet::new();
    let mut matched = 0usize;
    for entry in entries {
        let entry = entry
            .as_object()
            .ok_or(Error::new(ErrorCode::AmbiguousProfile))?;
        let id = entry
            .get("id")
            .and_then(Value::as_str)
            .ok_or(Error::new(ErrorCode::AmbiguousProfile))?;
        if !valid_profile_id(id) {
            return Err(Error::new(ErrorCode::AmbiguousProfile));
        }
        if !seen.insert(id) {
            return Err(Error::new(ErrorCode::AmbiguousProfile));
        }
        if id == applied {
            matched += 1;
        }
    }
    if matched != 1 {
        return Err(Error::new(ErrorCode::MissingAppliedProfile));
    }
    Ok(applied.to_owned())
}

pub(crate) fn validate_profile(profile: &[u8]) -> Result<(), Error> {
    let parsed = json::parse_object(profile)?;
    let provider =
        member(&parsed, "inferenceProvider").ok_or(Error::new(ErrorCode::NotCanonicalGateway))?;
    if string_value(profile, provider)? != "gateway" {
        return Err(Error::new(ErrorCode::NotCanonicalGateway));
    }
    let base_url = member(&parsed, "inferenceGatewayBaseUrl")
        .ok_or(Error::new(ErrorCode::NotCanonicalGateway))?;
    if string_value(profile, base_url)? != ALLOTO_GATEWAY_BASE_URL {
        return Err(Error::new(ErrorCode::NotCanonicalGateway));
    }
    let api_key = member(&parsed, "inferenceGatewayApiKey")
        .ok_or(Error::new(ErrorCode::NotCanonicalGateway))?;
    // Presence and string shape only. The value stays opaque.
    if !is_string_value(profile, api_key) {
        return Err(Error::new(ErrorCode::NotCanonicalGateway));
    }
    if let Some(models) = member(&parsed, json::INFERENCE_MODELS)
        && !models.is_array
    {
        return Err(Error::new(ErrorCode::InferenceModelsNotArray));
    }
    Ok(())
}

fn member<'a>(parsed: &'a json::ParsedObject, key: &str) -> Option<&'a json::Member> {
    parsed.members.iter().find(|member| member.key == key)
}

fn is_string_value(bytes: &[u8], member: &json::Member) -> bool {
    bytes.get(member.value_start) == Some(&b'"')
}

fn string_value(bytes: &[u8], member: &json::Member) -> Result<String, Error> {
    if !is_string_value(bytes, member) {
        return Err(Error::new(ErrorCode::NotCanonicalGateway));
    }
    serde_json::from_slice(&bytes[member.value_start..member.value_end])
        .map_err(|_| Error::new(ErrorCode::NotCanonicalGateway))
}

#[cfg(test)]
mod tests {
    use super::*;

    const META: &[u8] = br#"{
  "entries": [
    {"id":"user-profile","name":"Default"}
  ],
  "appliedId": "user-profile"
}"#;

    const PROFILE: &[u8] = br#"{
  "inferenceGatewayApiKey": "opaque-wrapped-value",
  "inferenceGatewayBaseUrl": "https://api.alloto.ai",
  "inferenceProvider": "gateway",
  "inferenceCredentialKind": "static"
}"#;

    #[test]
    fn accepts_the_documented_gateway_and_returns_the_active_id() {
        assert_eq!(
            validate_active_profile(META, PROFILE).unwrap(),
            "user-profile"
        );
    }

    #[test]
    fn rejects_duplicate_or_missing_applied_ids() {
        assert_eq!(
            validate_active_profile(
                br#"{"appliedId":"a","appliedId":"b","entries":[{"id":"a"}]}"#,
                PROFILE
            )
            .unwrap_err()
            .code(),
            ErrorCode::DuplicateKey
        );
        assert_eq!(
            validate_active_profile(br#"{"entries":[]}"#, PROFILE)
                .unwrap_err()
                .code(),
            ErrorCode::MissingAppliedProfile
        );
        assert_eq!(
            validate_active_profile(br#"{"appliedId":"a"}"#, PROFILE)
                .unwrap_err()
                .code(),
            ErrorCode::AmbiguousProfile
        );
    }

    #[test]
    fn refuses_path_like_or_dangling_profile_ids() {
        for id in ["", ".", "..", "_meta", "../x", "a/b", "a\\b", "a.b"] {
            let meta = format!(r#"{{"appliedId":"{id}","entries":[{{"id":"{id}"}}]}}"#);
            assert_eq!(
                validate_active_profile(meta.as_bytes(), PROFILE)
                    .unwrap_err()
                    .code(),
                ErrorCode::InvalidProfileId,
                "{id}"
            );
        }
        assert_eq!(
            validate_active_profile(
                br#"{"appliedId":"active","entries":[{"id":"other"}]}"#,
                PROFILE
            )
            .unwrap_err()
            .code(),
            ErrorCode::MissingAppliedProfile
        );
    }

    #[test]
    fn refuses_duplicate_entries_and_ambiguous_active_profiles() {
        assert_eq!(
            validate_active_profile(
                br#"{"appliedId":"a","entries":[{"id":"a"},{"id":"a"}]}"#,
                PROFILE
            )
            .unwrap_err()
            .code(),
            ErrorCode::AmbiguousProfile
        );
        assert_eq!(
            validate_active_profile(
                br#"{"appliedId":"a","entries":[{"id":"a"},{"id":"b"}]}"#,
                PROFILE
            )
            .unwrap(),
            "a"
        );
    }

    #[test]
    fn refuses_profiles_that_are_not_the_canonical_gateway() {
        for profile in [
            br#"{"inferenceProvider":"1p","inferenceGatewayBaseUrl":"https://api.alloto.ai","inferenceGatewayApiKey":"x"}"#.as_slice(),
            br#"{"inferenceProvider":"managed","inferenceGatewayBaseUrl":"https://api.alloto.ai","inferenceGatewayApiKey":"x"}"#.as_slice(),
            br#"{"inferenceProvider":"gateway","inferenceGatewayBaseUrl":"https://example.com","inferenceGatewayApiKey":"x"}"#.as_slice(),
            br#"{"inferenceProvider":"gateway","inferenceGatewayBaseUrl":"https://api.alloto.ai/"}"#.as_slice(),
            br#"{"inferenceProvider":"gateway","inferenceGatewayBaseUrl":"https://api.alloto.ai"}"#.as_slice(),
        ] {
            assert_eq!(
                validate_active_profile(META, profile).unwrap_err().code(),
                ErrorCode::NotCanonicalGateway
            );
        }
    }

    #[test]
    fn accepts_an_opaque_wrapped_key_without_decoding_it() {
        let profile = br#"{
  "inferenceGatewayApiKey": "\u006fpaque\"wrapped\\value",
  "inferenceGatewayBaseUrl": "https://api.alloto.ai",
  "inferenceProvider": "gateway"
}"#;
        assert_eq!(
            validate_active_profile(META, profile).unwrap(),
            "user-profile"
        );
    }

    #[test]
    fn refuses_a_non_array_models_field_but_never_inspects_the_key() {
        let profile = br#"{
  "inferenceGatewayApiKey": "opaque",
  "inferenceGatewayBaseUrl": "https://api.alloto.ai",
  "inferenceProvider": "gateway",
  "inferenceModels": {}
}"#;
        assert_eq!(
            validate_active_profile(META, profile).unwrap_err().code(),
            ErrorCode::InferenceModelsNotArray
        );
    }
}
