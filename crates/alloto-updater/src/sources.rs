//! Trusted download URL construction.
//!
//! The signed catalog contains no absolute URL. It contains only a validated,
//! relative, version-prefixed artifact path. Both the primary and GitHub
//! fallback URLs are derived here from fixed origins plus the caller-configured
//! GitHub repository, so a compromised catalog cannot redirect a download to
//! an attacker's host.

use crate::{Error, UpdatePlan};

/// The signed catalog URL required by D3.
pub const CATALOG_URL: &str = "https://dl.alloto.ai/desktop/latest.json";

/// The only primary download origin and path prefix.
pub const PRIMARY_BASE: &str = "https://dl.alloto.ai/desktop/";

/// The only fallback origin.
pub const GITHUB_BASE: &str = "https://github.com";

/// Where a download attempt should go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DownloadSource {
    /// `dl.alloto.ai`, first choice.
    Primary,
    /// GitHub Releases, retry only.
    GitHubFallback,
}

impl DownloadSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::GitHubFallback => "github-fallback",
        }
    }
}

/// One concrete URL for the selected plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DownloadTarget {
    pub source: DownloadSource,
    pub url: String,
}

/// The repository whose GitHub Releases are the fallback mirror.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseSources {
    github_owner: String,
    github_repo: String,
}

impl ReleaseSources {
    /// Configure the GitHub fallback repository.
    ///
    /// The owner must be a GitHub user/organisation name and the repository
    /// name must not contain path separators or traversal sequences.
    pub fn new(github_owner: &str, github_repo: &str) -> Result<Self, Error> {
        validate_owner(github_owner)?;
        validate_repo(github_repo)?;
        Ok(Self {
            github_owner: github_owner.to_owned(),
            github_repo: github_repo.to_owned(),
        })
    }

    /// Primary URL first, GitHub fallback second.
    pub fn download_targets(&self, plan: &UpdatePlan) -> [DownloadTarget; 2] {
        [
            DownloadTarget {
                source: DownloadSource::Primary,
                url: format!("{PRIMARY_BASE}{}", plan.artifact().path),
            },
            self.fallback_target(plan),
        ]
    }

    /// Retry targets after the primary failed. Only the mirror for the same
    /// selected artifact; this method cannot change the version or path.
    pub fn retry_targets(&self, plan: &UpdatePlan) -> [DownloadTarget; 1] {
        [self.fallback_target(plan)]
    }

    fn fallback_target(&self, plan: &UpdatePlan) -> DownloadTarget {
        DownloadTarget {
            source: DownloadSource::GitHubFallback,
            url: format!(
                "{GITHUB_BASE}/{}/{}/releases/download/v{}/{}",
                self.github_owner,
                self.github_repo,
                plan.version(),
                plan.artifact().file_name
            ),
        }
    }
}

fn validate_owner(owner: &str) -> Result<(), Error> {
    // GitHub user/organisation names: alphanumeric and single hyphens, no
    // leading/trailing hyphen, at most 39 characters.
    if owner.is_empty() {
        return Err(Error::InvalidGitHubRepo {
            reason: "owner is empty",
        });
    }
    if owner.len() > 39 {
        return Err(Error::InvalidGitHubRepo {
            reason: "owner is longer than 39 characters",
        });
    }
    if !owner.is_ascii() {
        return Err(Error::InvalidGitHubRepo {
            reason: "owner is not ASCII",
        });
    }
    if !starts_and_ends_alphanumeric(owner) {
        return Err(Error::InvalidGitHubRepo {
            reason: "owner must start and end with a letter or digit",
        });
    }
    if !owner
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(Error::InvalidGitHubRepo {
            reason: "owner may contain only letters, digits, and '-'",
        });
    }
    if owner.contains("--") {
        return Err(Error::InvalidGitHubRepo {
            reason: "owner may not contain consecutive hyphens",
        });
    }
    Ok(())
}

fn validate_repo(repo: &str) -> Result<(), Error> {
    if repo.is_empty() {
        return Err(Error::InvalidGitHubRepo {
            reason: "repository is empty",
        });
    }
    if repo.len() > 100 {
        return Err(Error::InvalidGitHubRepo {
            reason: "repository is longer than 100 characters",
        });
    }
    if !repo.is_ascii() {
        return Err(Error::InvalidGitHubRepo {
            reason: "repository is not ASCII",
        });
    }
    if repo == "." || repo == ".." || repo.contains("..") {
        return Err(Error::InvalidGitHubRepo {
            reason: "repository contains a traversal sequence",
        });
    }
    if !starts_and_ends_alphanumeric(repo) {
        return Err(Error::InvalidGitHubRepo {
            reason: "repository must start and end with a letter or digit",
        });
    }
    if !repo
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(Error::InvalidGitHubRepo {
            reason: "repository may contain only letters, digits, '.', '_', and '-'",
        });
    }
    Ok(())
}

fn starts_and_ends_alphanumeric(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes
        .first()
        .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && bytes
            .last()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
}
