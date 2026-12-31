//! Only the account's displayable quota fields are retained.
use super::{ApiKey, Endpoint, ErrorCode, Issue, http};
use serde::Deserialize;

pub(super) const PATH: &str = "/v1/desktop/quota";

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
pub struct QuotaWindow {
    pub used_percent: u32,
    pub resets_at: Option<i64>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct SubscriptionQuota {
    pub plan: String,
    pub as_of: i64,
    /// Only the fixed subscription period. Older servers omit this field.
    pub term_elapsed_percent: Option<u32>,
    pub window_5h: Option<QuotaWindow>,
    pub window_7d: Option<QuotaWindow>,
    pub month: QuotaWindow,
}

/// Blocking read for the desktop background executor. None authoritatively
/// clears an old quota; a transport or decoding failure has no such authority.
pub fn fetch_quota(key: &ApiKey, endpoint: &Endpoint) -> Result<Option<SubscriptionQuota>, Issue> {
    let failed = || Issue::new(ErrorCode::Network, "Could not refresh subscription usage.");
    let body = http::quota_body(key, endpoint).map_err(|_| failed())?;
    if body.is_empty() {
        return Ok(None);
    }
    let quota: SubscriptionQuota = serde_json::from_slice(&body).map_err(|_| failed())?;
    let valid_date = |v| (1..=253_402_300_799_i64).contains(&v);
    if quota.plan.trim().is_empty()
        || quota.plan.len() > 256
        || quota.plan.chars().any(char::is_control)
        || quota.plan.contains(key.expose())
        || !valid_date(quota.as_of)
        || quota.term_elapsed_percent.is_some_and(|p| p > 100)
        || !quota.month.resets_at.is_some_and(valid_date)
        || [quota.window_5h, quota.window_7d]
            .into_iter()
            .flatten()
            .any(|w| w.used_percent > 100 || !w.resets_at.is_none_or(valid_date))
    {
        return Err(failed());
    }
    Ok(Some(quota))
}
