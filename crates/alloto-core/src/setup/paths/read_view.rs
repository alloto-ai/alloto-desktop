//! Operation-scoped adapter read view.
//!
//! Adapters plan from the bytes of an existing client configuration and from a
//! few existence/policy probes. For a native target those reads use the host
//! filesystem exactly as before. For a WSL target the adapter must never touch
//! the host filesystem by spelling a Linux logical path as a host path: instead
//! the transaction hands the planner one operation-scoped [`AdapterReads`]
//! backend that resolves the path through the verified WSL proof and reads it
//! through the world. A read that cannot be proven falls closed as an error and
//! is never reported as an absent file.
//!
//! Native policy (symlink and ownership checks, compare-and-swap object
//! identity) is preserved by [`NativeReads`]. The WSL side returns bytes only;
//! the transaction owner captures and proves object identity, so the read view
//! never fabricates a host descriptor or identity for a distribution file.
//!
//! The WSL transaction owner wires [`WorldReads`] through
//! `adapters::plan_with_view`. Its probe routes the exact logical path to the
//! world's verified logical leaf evidence and fails closed when a world cannot
//! answer that probe; the WSL-only items stay compiled in every build.
#![allow(dead_code)]

use std::ops::Deref;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use super::super::fsops::{
    self, AntigravityGatewayEnvPresence, GooseProvidersListing, ObjectIdentity,
};
use super::super::types::{ErrorCode, Issue, Scope};
use super::super::wsl::{WslDistro, WslLocation, WslWorld, valid_logical};
use super::TargetContext;
use super::wsl_paths::LinuxPath;

/// What one probed path is, when it can be proven to exist. `Ok(None)` from a
/// probe means proven absent; an unprovable or unsafe path is an error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProbeKind {
    File,
    Directory,
    Symlink,
    Other,
}

/// Bytes read from an existing object, plus the native identity/descriptor when
/// the backend can prove one. The WSL backend always returns `None` for the
/// identity and descriptor: the transaction owner captures those.
pub(crate) struct ViewCapture {
    pub bytes: Vec<u8>,
    pub identity: Option<ObjectIdentity>,
    pub source: Option<Arc<std::fs::File>>,
}

/// The adapter-facing read operations. One implementation is chosen per
/// operation; it is never inferred from a path spelling.
pub(crate) trait AdapterReads {
    /// The bytes of an existing regular file and, when available, the exact
    /// object identity/descriptor captured with them. `Ok(None)` only when the
    /// object is proven absent; unknown or unsafe objects are an error.
    fn read_captured(&self, path: &Path) -> Result<Option<ViewCapture>, Issue>;

    /// What is at `path`, or `Ok(None)` only when it is proven absent.
    fn probe(&self, path: &Path) -> Result<Option<ProbeKind>, Issue>;

    /// The entries of a directory, or `Ok(None)` when it is proven absent.
    fn list_files(&self, dir: &Path) -> Result<Option<Vec<PathBuf>>, Issue>;

    fn read_optional(&self, path: &Path) -> Result<Option<Vec<u8>>, Issue> {
        Ok(self.read_captured(path)?.map(|capture| capture.bytes))
    }

    fn is_file(&self, path: &Path) -> Result<bool, Issue> {
        Ok(matches!(self.probe(path)?, Some(ProbeKind::File)))
    }

    fn exists(&self, path: &Path) -> Result<bool, Issue> {
        Ok(self.probe(path)?.is_some())
    }

    /// One bounded private proof of the fixed Goose provider folder under
    /// `dir`. The default fails closed; only the WSL read view and a verified
    /// world answer it.
    fn goose_custom_providers(&self, _dir: &Path) -> Result<Option<GooseProvidersListing>, Issue> {
        Err(Issue::new(
            ErrorCode::UnsupportedReplace,
            "The Goose provider folder listing is not available through this read view; nothing was changed.",
        ))
    }

    /// Bounded bytes of the fixed Grok system policy at `path`, or a proven
    /// absence. The default fails closed.
    fn grok_system_requirements(&self, _path: &Path) -> Result<Option<Vec<u8>>, Issue> {
        Err(Issue::new(
            ErrorCode::UnsupportedReplace,
            "The Grok system policy is not available through this read view; nothing was changed.",
        ))
    }

    /// Existence only of the fixed Antigravity administrator settings file at
    /// `path`; `Ok(false)` is a proven absence. The default fails closed.
    fn antigravity_admin_settings_present(&self, _path: &Path) -> Result<bool, Issue> {
        Err(Issue::new(
            ErrorCode::UnsupportedReplace,
            "The Antigravity administrator settings existence is not available through this read view; nothing was changed.",
        ))
    }

    /// Nonsecret presence booleans of the two fixed `AGY_LLM_GATEWAY_*`
    /// overrides. The default fails closed.
    fn antigravity_gateway_env_presence(&self) -> Result<AntigravityGatewayEnvPresence, Issue> {
        Err(Issue::new(
            ErrorCode::UnsupportedReplace,
            "The Antigravity gateway environment is not available through this read view; nothing was changed.",
        ))
    }
}

/// The preserved native filesystem policy.
pub(crate) struct NativeReads;

static NATIVE_READS: NativeReads = NativeReads;

impl AdapterReads for NativeReads {
    fn read_captured(&self, path: &Path) -> Result<Option<ViewCapture>, Issue> {
        match fsops::read_optional_captured(path)? {
            Some(captured) => Ok(Some(ViewCapture {
                bytes: captured.bytes,
                identity: Some(captured.identity),
                source: Some(captured.file),
            })),
            None => Ok(None),
        }
    }

    fn probe(&self, path: &Path) -> Result<Option<ProbeKind>, Issue> {
        match std::fs::symlink_metadata(path) {
            Ok(metadata) => {
                let kind = if super::is_link(&metadata) {
                    ProbeKind::Symlink
                } else if metadata.is_file() {
                    ProbeKind::File
                } else if metadata.is_dir() {
                    ProbeKind::Directory
                } else {
                    ProbeKind::Other
                };
                Ok(Some(kind))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(Issue::io(path, &error)),
        }
    }

    fn list_files(&self, dir: &Path) -> Result<Option<Vec<PathBuf>>, Issue> {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(Issue::io(dir, &error)),
        };
        let mut paths = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| Issue::io(dir, &error))?;
            paths.push(entry.path());
        }
        paths.sort();
        Ok(Some(paths))
    }
}

/// The adapter's planning context plus the one read backend for this operation.
///
/// It dereferences to the underlying [`TargetContext`] so path selection keeps
/// using the same fields and helpers everywhere; only the reads change.
pub(crate) struct ReadContext<'a> {
    context: &'a TargetContext,
    reads: &'a dyn AdapterReads,
}

impl<'a> ReadContext<'a> {
    pub(crate) fn new(context: &'a TargetContext, reads: &'a dyn AdapterReads) -> Self {
        Self { context, reads }
    }

    /// The preserved native read path.
    pub(crate) fn native(context: &'a TargetContext) -> Self {
        Self {
            context,
            reads: &NATIVE_READS,
        }
    }

    pub(crate) fn reads(&self) -> &'a dyn AdapterReads {
        self.reads
    }

    pub(crate) fn target(&self) -> &'a TargetContext {
        self.context
    }

    /// Whether this planning operation belongs to a WSL scope. WSL planning
    /// never runs a native filesystem check on a logical path.
    pub(crate) fn wsl(&self) -> bool {
        matches!(self.context.scope, Scope::Wsl { .. })
    }

    pub(crate) fn read_captured(&self, path: &Path) -> Result<Option<ViewCapture>, Issue> {
        self.reads.read_captured(path)
    }

    pub(crate) fn read_optional(&self, path: &Path) -> Result<Option<Vec<u8>>, Issue> {
        self.reads.read_optional(path)
    }

    pub(crate) fn probe(&self, path: &Path) -> Result<Option<ProbeKind>, Issue> {
        self.reads.probe(path)
    }

    pub(crate) fn is_file(&self, path: &Path) -> Result<bool, Issue> {
        self.reads.is_file(path)
    }

    pub(crate) fn exists(&self, path: &Path) -> Result<bool, Issue> {
        self.reads.exists(path)
    }

    pub(crate) fn goose_custom_providers(
        &self,
        dir: &Path,
    ) -> Result<Option<GooseProvidersListing>, Issue> {
        self.reads.goose_custom_providers(dir)
    }

    pub(crate) fn grok_system_requirements(&self, path: &Path) -> Result<Option<Vec<u8>>, Issue> {
        self.reads.grok_system_requirements(path)
    }

    pub(crate) fn antigravity_admin_settings_present(&self, path: &Path) -> Result<bool, Issue> {
        self.reads.antigravity_admin_settings_present(path)
    }

    pub(crate) fn antigravity_gateway_env_presence(
        &self,
    ) -> Result<AntigravityGatewayEnvPresence, Issue> {
        self.reads.antigravity_gateway_env_presence()
    }
}

impl Deref for ReadContext<'_> {
    type Target = TargetContext;

    fn deref(&self) -> &TargetContext {
        self.context
    }
}

/// Parse one adapter-visible WSL path as a canonical absolute Linux logical
/// path. Adapters build these paths from the verified Linux home with
/// `PathBuf::join`, and on a Windows host that join appends `\`, so a
/// legitimate adapter spelling may mix `/` and `\` after a leading `/`. A
/// drive (`C:/...`), UNC (`\\...`, `//...`) or root-relative Windows (`\...`)
/// spelling never begins with `/` and is refused; after host separators are
/// normalised, the result must still be a canonical Linux path with no empty,
/// `.` or `..` component, no control character and no drive-like `:` component.
fn adapter_logical_path(path: &Path) -> Result<LinuxPath, Issue> {
    let unsafe_path = || {
        Issue::new(
            ErrorCode::UnsafePath,
            "A WSL plan path is not a canonical absolute Linux path inside an allowed WSL root.",
        )
        .at_path(path.display().to_string())
    };
    let text = path.to_str().ok_or_else(unsafe_path)?;
    if !text.starts_with('/') {
        return Err(unsafe_path());
    }
    let normalized = text.replace('\\', "/");
    let logical = LinuxPath::parse(&normalized).map_err(|_| unsafe_path())?;
    if !valid_logical(logical.as_str()) || logical.components().any(|part| part.contains(':')) {
        return Err(unsafe_path());
    }
    Ok(logical)
}

/// Structural-only path check for a WSL plan: canonical absolute Linux,
/// inside an allowed Linux root and free of `.`/`..`/backslash/drive/UNC/
/// control spellings. The verified WSL proof owns the real filesystem checks
/// (symlink resolution, mount and component safety); walking the host
/// filesystem here would be a wrong-host read on a Linux logical path.
pub(crate) fn check_plan_path(roots: &[PathBuf], path: &Path) -> Result<(), Issue> {
    let message =
        "A WSL plan path is not a canonical absolute Linux path inside an allowed WSL root.";
    let logical_roots: Vec<LinuxPath> = roots
        .iter()
        .filter_map(|root| adapter_logical_path(root).ok())
        .collect();
    if !logical_roots.is_empty() {
        // A real WSL context always has its verified Linux home among the
        // roots, so the host state root or any Windows drive spelling can
        // never stand in for a logical plan path.
        let logical = adapter_logical_path(path)?;
        if logical_roots
            .iter()
            .any(|root| logical.starts_with_path(root))
        {
            return Ok(());
        }
        return Err(Issue::new(ErrorCode::UnsafePath, message).at_path(path.display().to_string()));
    }
    // Only the test mirror context on a Windows host has no Linux root at all;
    // keep its host-absolute containment check so mirror tests behave as
    // before without weakening any real WSL plan.
    let inside_root = path.is_absolute()
        && roots
            .iter()
            .any(|root| root.is_absolute() && path.starts_with(root));
    if !inside_root
        || path
            .components()
            .any(|part| matches!(part, Component::ParentDir))
    {
        return Err(Issue::new(ErrorCode::UnsafePath, message).at_path(path.display().to_string()));
    }
    Ok(())
}

/// The WSL read backend for one transaction operation. Every path is mapped by
/// the world from the adapter-visible spelling to a logical Linux path and then
/// resolved through the verified proof, so an arbitrary host or UNC path is
/// never read directly.
pub(crate) struct WorldReads<'a> {
    world: &'a dyn WslWorld,
    distro: &'a WslDistro,
}

impl<'a> WorldReads<'a> {
    pub(crate) fn new(world: &'a dyn WslWorld, distro: &'a WslDistro) -> Self {
        Self { world, distro }
    }

    /// The exact Linux logical path of one adapter-visible path. The mapping
    /// comes from the bound world only; an unusable logical path is refused.
    fn exact_logical(&self, path: &Path) -> Result<String, Issue> {
        let logical = self.world.logical_of_view(self.distro, path)?;
        if !valid_logical(&logical) || LinuxPath::parse(&logical).is_err() {
            return Err(Issue::new(
                ErrorCode::UnsafePath,
                "A WSL adapter path is not a usable Linux logical path; nothing was changed.",
            ));
        }
        Ok(logical)
    }

    fn locate(&self, path: &Path) -> Result<WslLocation, Issue> {
        let logical = self.exact_logical(path)?;
        let location = self.world.resolve(self.distro, &logical)?;
        if location.logical != logical {
            return Err(Issue::new(
                ErrorCode::UnsafePath,
                "A WSL adapter path did not resolve to its own logical location; nothing was changed.",
            ));
        }
        Ok(location)
    }
}

impl AdapterReads for WorldReads<'_> {
    fn read_captured(&self, path: &Path) -> Result<Option<ViewCapture>, Issue> {
        let location = self.locate(path)?;
        let Some(stat) = self.world.stat(self.distro, &location)? else {
            return Ok(None);
        };
        let bytes = self.world.read(self.distro, &location, &stat)?;
        // Identity and the host descriptor are captured by the transaction
        // owner; the read view never fabricates them across the WSL boundary.
        Ok(Some(ViewCapture {
            bytes,
            identity: None,
            source: None,
        }))
    }

    fn probe(&self, path: &Path) -> Result<Option<ProbeKind>, Issue> {
        // The leaf's own kind (in particular whether the leaf itself is a
        // symbolic link) must come from the world's verified logical leaf
        // evidence for the exact logical path; a physical stat only reports
        // the resolved object and would lose that evidence.
        let logical = self.exact_logical(path)?;
        self.world.probe_logical_leaf(self.distro, &logical)
    }

    fn list_files(&self, _dir: &Path) -> Result<Option<Vec<PathBuf>>, Issue> {
        Err(Issue::new(
            ErrorCode::UnsupportedReplace,
            "Listing a WSL directory is not available through the read view; nothing was changed.",
        ))
    }

    fn goose_custom_providers(&self, dir: &Path) -> Result<Option<GooseProvidersListing>, Issue> {
        // The only directory this proof may enumerate is the fixed Goose
        // provider folder below the verified Linux home.
        let expected = fsops::goose_custom_providers_logical_dir(self.distro)?;
        let logical = self.exact_logical(dir)?;
        if logical != expected {
            return Err(Issue::new(
                ErrorCode::UnsafePath,
                "The WSL Goose provider folder is not the fixed verified location; nothing was changed.",
            ));
        }
        self.world.goose_custom_providers(self.distro)
    }

    fn grok_system_requirements(&self, path: &Path) -> Result<Option<Vec<u8>>, Issue> {
        // Dedicated fixed-path guard: no caller-supplied system path is ever
        // read through the read view, and only the exact canonical Linux
        // spelling reaches the world (never a Windows drive or backslash form).
        if path.to_str() != Some(fsops::GROK_SYSTEM_REQUIREMENTS_PATH) {
            return Err(Issue::new(
                ErrorCode::UnsafePath,
                "The WSL Grok system policy path is not the fixed verified location; nothing was changed.",
            ));
        }
        self.world.grok_system_requirements(self.distro)
    }

    fn antigravity_admin_settings_present(&self, path: &Path) -> Result<bool, Issue> {
        if path.to_str() != Some(fsops::ANTIGRAVITY_ADMIN_SETTINGS_PATH) {
            return Err(Issue::new(
                ErrorCode::UnsafePath,
                "The WSL Antigravity administrator settings path is not the fixed verified location; nothing was changed.",
            ));
        }
        self.world.antigravity_admin_settings_present(self.distro)
    }

    fn antigravity_gateway_env_presence(&self) -> Result<AntigravityGatewayEnvPresence, Issue> {
        self.world.antigravity_gateway_env_presence(self.distro)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::ModelChoice;
    use crate::setup::adapters::{self, Wire};
    use crate::setup::execute::test_tempdir;
    use crate::setup::menu::menu_for;
    use crate::setup::paths::Platform;
    use crate::setup::types::{ApiKey, Catalog, ClientId, Endpoint, Model, Target};
    use crate::setup::wsl::context_for;
    use crate::setup::wsl::synthetic::SyntheticWorld;
    use std::collections::BTreeMap;

    const HOME: &str = "/home/alice";
    const GUID: &str = "12345678-1234-5678-9abc-123456789abc";

    fn context(client: &str, state: &Path) -> TargetContext {
        context_at(client, &PathBuf::from(HOME), state)
    }

    fn context_at(client: &str, home: &Path, state: &Path) -> TargetContext {
        TargetContext {
            client: ClientId::parse(client).expect("client"),
            scope: Scope::wsl("Ubuntu").expect("scope"),
            home: home.to_path_buf(),
            state_root: state.to_path_buf(),
            platform: Platform::Linux,
            dirs: BTreeMap::new(),
            hosted: false,
        }
    }

    fn key() -> ApiKey {
        ApiKey::parse("alloto-synthetic-test-key-0001").expect("key")
    }

    fn catalog(key: &ApiKey) -> Catalog {
        Catalog::new(
            vec![Model {
                id: "claude-sonnet-4-5".to_owned(),
                name: None,
            }],
            Endpoint::production(),
            key,
        )
    }

    fn wire<'a>(key: &'a ApiKey, catalog: &'a Catalog) -> Wire<'a> {
        Wire {
            key,
            endpoint: catalog.endpoint(),
            models: catalog.models(),
            menu: None,
        }
    }

    fn fixture() -> (tempfile::TempDir, SyntheticWorld) {
        let temp = test_tempdir();
        let world = SyntheticWorld::new(temp.path());
        world.add_distro("Ubuntu", GUID, HOME, true);
        (temp, world)
    }

    struct FailingReads;
    impl AdapterReads for FailingReads {
        fn read_captured(&self, _path: &Path) -> Result<Option<ViewCapture>, Issue> {
            Err(Issue::new(
                ErrorCode::UnsafePath,
                "The WSL read could not be proven; nothing was changed.",
            ))
        }
        fn probe(&self, _path: &Path) -> Result<Option<ProbeKind>, Issue> {
            Err(Issue::new(
                ErrorCode::UnsafePath,
                "The WSL probe could not be proven; nothing was changed.",
            ))
        }
        fn list_files(&self, _dir: &Path) -> Result<Option<Vec<PathBuf>>, Issue> {
            Err(Issue::code(ErrorCode::UnsupportedReplace))
        }
    }

    struct AbsentReads;
    impl AdapterReads for AbsentReads {
        fn read_captured(&self, _path: &Path) -> Result<Option<ViewCapture>, Issue> {
            Ok(None)
        }
        fn probe(&self, _path: &Path) -> Result<Option<ProbeKind>, Issue> {
            Ok(None)
        }
        fn list_files(&self, _dir: &Path) -> Result<Option<Vec<PathBuf>>, Issue> {
            Ok(None)
        }
    }

    /// Codex runs inside the distribution, so its settings must not name the
    /// list by the path Windows sees.
    #[test]
    fn codex_in_a_distribution_is_told_a_linux_path() {
        let (temp, world) = fixture();
        let target = Target::new(
            ClientId::parse("codex").unwrap(),
            Scope::wsl("Ubuntu").unwrap(),
        );
        let distro = world.distro("Ubuntu", true).unwrap();
        let context = context_for(&target, &distro, temp.path()).unwrap();
        let key = key();
        let catalog = catalog(&key).with_client_lists(None, Some(Vec::new()));
        let menu = menu_for("codex", &catalog, &ModelChoice::All).unwrap();
        let wire = Wire {
            menu: Some(&menu),
            ..wire(&key, &catalog)
        };
        let plan = adapters::plan_with_view(&context, &wire, None, &AbsentReads).unwrap();
        let named = format!("model_catalog_json = \"{HOME}/.codex/alloto-models.json\"");
        assert!(
            plan.writes
                .iter()
                .any(|write| String::from_utf8_lossy(&write.bytes).contains(&named))
        );
    }

    #[test]
    fn claude_code_reads_through_the_world_not_the_native_filesystem() {
        let (temp, world) = fixture();
        let original = b"{\"env\":{\"KEEP\":\"1\"},\"other\":true}\n".to_vec();
        let logical = format!("{HOME}/.claude/settings.json");
        world.write_file("Ubuntu", &logical, &original, 0o600);
        // The synthetic world maps its mirror home to the Linux logical path;
        // planning must fetch the bytes through the world, not by reading the
        // mirror as a host file.
        let mirror_home = world.view_home("Ubuntu");
        let ctx = context_at("claude-code", &mirror_home, &temp.path().join("state"));
        let distro = world.distro("Ubuntu", false).expect("distro");
        let reads = WorldReads::new(&world, &distro);
        let k = key();
        let c = catalog(&k);
        let plan = adapters::plan_with_view(&ctx, &wire(&k, &c), None, &reads).expect("plan");
        assert_eq!(plan.writes.len(), 1);
        assert_eq!(plan.writes[0].expected, Some(fsops::hash_bytes(&original)));
        assert_eq!(plan.writes[0].path, world.view_path("Ubuntu", &logical));
        // Nothing was written and no identity was fabricated across the boundary.
        assert!(plan.writes[0].expected_identity.is_none());
        assert!(plan.writes[0].source.is_none());
        let body = String::from_utf8_lossy(&plan.writes[0].bytes).into_owned();
        assert!(body.contains("api.alloto.ai"));
        assert!(body.contains("\"KEEP\":\"1\""));

        // The same mirror file is refused when the read view is bound to a
        // different distribution: proof it is not read natively.
        world.add_distro(
            "Debian",
            "abcdef01-2345-6789-abcd-ef0123456789",
            "/home/{{USERNAME_cogjvfbj2v4rr4qfbe4ibrturi}}",
            true,
        );
        let other = world.distro("Debian", false).expect("other distro");
        let wrong = WorldReads::new(&world, &other);
        let error = adapters::plan_with_view(&ctx, &wire(&k, &c), None, &wrong)
            .expect_err("must not read outside the bound distribution");
        assert_eq!(error.code, ErrorCode::UnsafePath);
    }

    #[test]
    fn codex_auth_kind_is_read_through_the_world_without_copying_material() {
        let (temp, world) = fixture();
        let config = format!("{HOME}/.codex/config.toml");
        let auth = format!("{HOME}/.codex/auth.json");
        world.write_file("Ubuntu", &config, b"model = \"old\"\n", 0o600);
        world.write_file(
            "Ubuntu",
            &auth,
            b"{\"auth_mode\":\"chatgpt\",\"tokens\":{\"access_token\":\"OAUTH-SECRET-SENTINEL\"}}",
            0o600,
        );
        let mirror_home = world.view_home("Ubuntu");
        let ctx = context_at("codex", &mirror_home, &temp.path().join("state"));
        let distro = world.distro("Ubuntu", false).expect("distro");
        let reads = WorldReads::new(&world, &distro);
        let k = key();
        let c = catalog(&k);
        let plan = adapters::plan_with_view(&ctx, &wire(&k, &c), None, &reads).expect("plan");
        let body = String::from_utf8_lossy(&plan.writes[0].bytes).into_owned();
        assert!(body.contains("requires_openai_auth = true"));
        // The OAuth material is never copied into the planned configuration.
        assert!(!body.contains("OAUTH-SECRET-SENTINEL"));

        // An API-key-only sign-in is not a ChatGPT account.
        world.write_file(
            "Ubuntu",
            &auth,
            b"{\"OPENAI_API_KEY\":\"sk-synthetic\",\"auth_mode\":\"apikey\"}",
            0o600,
        );
        let plan = adapters::plan_with_view(&ctx, &wire(&k, &c), None, &reads).expect("plan");
        let body = String::from_utf8_lossy(&plan.writes[0].bytes).into_owned();
        assert!(!body.contains("requires_openai_auth"));
    }

    #[test]
    fn unknown_or_unsafe_reads_fail_closed_instead_of_reading_as_absent() {
        let (temp, _world) = fixture();
        let ctx = context("claude-code", &temp.path().join("state"));
        let k = key();
        let c = catalog(&k);
        let error = adapters::plan_with_view(&ctx, &wire(&k, &c), None, &FailingReads)
            .expect_err("unknown must not be treated as absent");
        assert_eq!(error.code, ErrorCode::UnsafePath);

        let ctx = context("codex", &temp.path().join("state"));
        let error = adapters::plan_with_view(&ctx, &wire(&k, &c), None, &FailingReads)
            .expect_err("codex unknown read must fail closed");
        assert_eq!(error.code, ErrorCode::UnsafePath);
    }

    #[test]
    fn goose_wsl_reads_use_the_operation_proof_and_unknown_reads_fail_closed() {
        let (temp, world) = fixture();
        let mirror_home = world.view_home("Ubuntu");
        let ctx = context_at("goose", &mirror_home, &temp.path().join("state"));
        let distro = world.distro("Ubuntu", false).expect("distro");
        let reads = WorldReads::new(&world, &distro);
        let k = key();
        let c = catalog(&k);
        let plan = adapters::plan_with_view(&ctx, &wire(&k, &c), None, &reads)
            .expect("goose plan through the proven provider folder");
        assert_eq!(plan.writes.len(), 2);
        assert!(
            plan.writes.iter().all(|write| !write.path.exists()),
            "planning must not create host files"
        );
        let error = adapters::plan_with_view(&ctx, &wire(&k, &c), None, &FailingReads)
            .expect_err("unrouted goose read must fail closed");
        assert_eq!(error.code, ErrorCode::UnsafePath);
    }

    #[test]
    fn world_without_the_leaf_probe_delegate_fails_closed_for_openclaw() {
        // A world that inherits the defaulted leaf probe (the old synthetic
        // shape) never infers an unchecked `File` from the resolved target:
        // the exact logical path is routed to the fail-closed default.
        use crate::setup::wsl::{WslBackendKind, WslDirId, WslObjectRef, WslStat};
        struct NoLeafWorld<'a>(&'a SyntheticWorld);
        impl WslWorld for NoLeafWorld<'_> {
            fn distro(&self, _name: &str, _action_may_start: bool) -> Result<WslDistro, Issue> {
                unimplemented!()
            }
            fn logical_of_view(&self, distro: &WslDistro, view: &Path) -> Result<String, Issue> {
                self.0.logical_of_view(distro, view)
            }
            fn location(
                &self,
                _distro: &WslDistro,
                _physical: &str,
                _backend: WslBackendKind,
            ) -> Result<WslLocation, Issue> {
                unimplemented!()
            }
            fn resolve(&self, _distro: &WslDistro, _logical: &str) -> Result<WslLocation, Issue> {
                unimplemented!()
            }
            fn parents(
                &self,
                _distro: &WslDistro,
                _location: &WslLocation,
            ) -> Result<Vec<WslDirId>, Issue> {
                unimplemented!()
            }
            fn stat(
                &self,
                _distro: &WslDistro,
                _location: &WslLocation,
            ) -> Result<Option<WslStat>, Issue> {
                unimplemented!()
            }
            fn create_stage(
                &self,
                _distro: &WslDistro,
                _target: &WslLocation,
                _name: &str,
            ) -> Result<WslStat, Issue> {
                unimplemented!()
            }
            fn fill_stage(
                &self,
                _distro: &WslDistro,
                _stage: &WslObjectRef,
                _bytes: &[u8],
            ) -> Result<WslStat, Issue> {
                unimplemented!()
            }
            fn read(
                &self,
                _distro: &WslDistro,
                _location: &WslLocation,
                _expected: &WslStat,
            ) -> Result<Vec<u8>, Issue> {
                unimplemented!()
            }
            fn rename_no_replace(
                &self,
                _distro: &WslDistro,
                _from: &WslLocation,
                _to: &WslLocation,
                _expected: &WslStat,
            ) -> Result<(), Issue> {
                unimplemented!()
            }
            fn remove_if_match(
                &self,
                _distro: &WslDistro,
                _location: &WslLocation,
                _expected: &WslStat,
            ) -> Result<(), Issue> {
                unimplemented!()
            }
            fn chmod_owner_only(
                &self,
                _distro: &WslDistro,
                _location: &WslLocation,
                _expected: &WslStat,
            ) -> Result<WslStat, Issue> {
                unimplemented!()
            }
            fn sync_parent(
                &self,
                _distro: &WslDistro,
                _location: &WslLocation,
            ) -> Result<(), Issue> {
                unimplemented!()
            }
            fn host_key(&self, _location: &WslLocation) -> String {
                unimplemented!()
            }
            fn native_key(&self, _path: &Path) -> Option<String> {
                unimplemented!()
            }
        }

        let (temp, world) = fixture();
        let config = format!("{HOME}/.openclaw/openclaw.json");
        world.write_file("Ubuntu", &config, b"{ \"theme\": \"dark\" }\n", 0o600);
        let mirror_home = world.view_home("Ubuntu");
        let ctx = context_at("openclaw", &mirror_home, &temp.path().join("state"));
        let k = key();
        let c = catalog(&k);
        let distro = world.distro("Ubuntu", false).expect("distro");
        let no_leaf = NoLeafWorld(&world);
        let reads = WorldReads::new(&no_leaf, &distro);
        let error = reads
            .probe(&world.view_path("Ubuntu", &config))
            .expect_err("default leaf probe must fail closed");
        assert_eq!(error.code, ErrorCode::UnsupportedReplace);
        let error = adapters::plan_with_view(&ctx, &wire(&k, &c), None, &reads)
            .expect_err("openclaw must stay closed without the leaf delegate");
        assert_eq!(error.code, ErrorCode::UnsupportedReplace);
        // Nothing was written and the config file is untouched.
        assert_eq!(
            world.read_file("Ubuntu", &config),
            Some(b"{ \"theme\": \"dark\" }\n".to_vec())
        );
    }

    #[test]
    fn routed_adapter_reads_use_the_same_view() {
        let (temp, world) = fixture();
        let original = b"{}\n".to_vec();
        let models = format!("{HOME}/.pi/agent/models.json");
        let settings = format!("{HOME}/.pi/agent/settings.json");
        world.write_file("Ubuntu", &models, &original, 0o600);
        world.write_file("Ubuntu", &settings, &original, 0o600);
        let mirror_home = world.view_home("Ubuntu");
        let distro = world.distro("Ubuntu", false).expect("distro");
        let reads = WorldReads::new(&world, &distro);
        let k = key();
        let c = catalog(&k);
        let ctx = context_at("pi", &mirror_home, &temp.path().join("state"));
        let plan = adapters::plan_with_view(&ctx, &wire(&k, &c), None, &reads).expect("pi plan");
        assert_eq!(plan.writes.len(), 2);
        assert_eq!(plan.writes[0].expected, Some(fsops::hash_bytes(&original)));
        assert_eq!(plan.writes[1].expected, Some(fsops::hash_bytes(&original)));
        // An unprovable read fails closed for pi too, rather than reading as absent.
        let error = adapters::plan_with_view(&ctx, &wire(&k, &c), None, &FailingReads)
            .expect_err("pi must fail closed");
        assert_eq!(error.code, ErrorCode::UnsafePath);
    }

    #[test]
    fn wsl_plan_paths_are_validated_structurally_without_a_host_symlink_walk() {
        let root = PathBuf::from(HOME);
        let ok = root.join(".claude").join("settings.json");
        assert!(check_plan_path(std::slice::from_ref(&root), &ok).is_ok());
        let outside = PathBuf::from("/etc/passwd");
        assert_eq!(
            check_plan_path(std::slice::from_ref(&root), &outside)
                .unwrap_err()
                .code,
            ErrorCode::UnsafePath
        );
        let traversal = PathBuf::from(format!("{HOME}/.claude/../../escape"));
        assert!(check_plan_path(std::slice::from_ref(&root), &traversal).is_err());
    }

    #[test]
    fn wsl_plan_paths_accept_canonical_linux_and_windows_joined_spellings() {
        let home = PathBuf::from(HOME);
        let roots = [home.clone(), PathBuf::from(r"C:\Users\host\state")];
        let canonical = PathBuf::from(format!("{HOME}/.claude/settings.json"));
        assert!(check_plan_path(&roots, &canonical).is_ok());

        // A Windows host `PathBuf::join` appends `\` to the Linux home string,
        // so the actual adapter-visible path keeps the leading `/` but uses
        // host separators for its joined components.
        let windows_joined = PathBuf::from(r"/home/alice\.claude\settings.json");
        assert!(check_plan_path(&roots, &windows_joined).is_ok());
        let mixed = PathBuf::from(r"/home/alice\.config/opencode\opencode.json");
        assert!(check_plan_path(&roots, &mixed).is_ok());

        // The equivalent join on the running host stays accepted.
        let portable = home.join(".claude").join("settings.json");
        assert!(check_plan_path(&roots, &portable).is_ok());

        // Every selected directory root bounds its own subtree on component
        // boundaries, never on a string prefix.
        let selected = PathBuf::from("/opt/alloto-selected");
        let with_selected = [home.clone(), selected.clone()];
        assert!(check_plan_path(&with_selected, &selected.join("config.json")).is_ok());
        assert!(
            check_plan_path(
                &with_selected,
                Path::new(r"/opt/alloto-selected\config.json")
            )
            .is_ok()
        );
        assert!(
            check_plan_path(
                &with_selected,
                Path::new("/opt/alloto-selected-other/config.json")
            )
            .is_err()
        );
        assert!(check_plan_path(&roots, Path::new("/home/alice2/.claude/settings.json")).is_err());
    }

    #[test]
    fn wsl_plan_paths_reject_windows_external_unc_dots_and_control() {
        let roots = [
            PathBuf::from(HOME),
            PathBuf::from("/opt/alloto-selected"),
            PathBuf::from(r"C:\Users\host\state"),
        ];
        for bad in [
            "C:/home/alice/.claude/settings.json",
            r"C:\home\alice\.claude\settings.json",
            r"\home\alice\.claude\settings.json",
            r"\\wsl.localhost\Ubuntu-22.04\home\alice\.claude\settings.json",
            "//wsl.localhost/Ubuntu-22.04/home/alice/.claude/settings.json",
            r"C:\Users\host\state\settings.json",
            "relative/.claude/settings.json",
            "/etc/passwd",
            "/opt/alloto-selected-other/config.json",
            "/home/alice2/.claude/settings.json",
            "/home/alice/.claude/../escape",
            r"/home/alice\..\..\etc\passwd",
            "/home/alice/./.claude/settings.json",
            "/home/alice/.claude//settings.json",
            "/home/alice/.claude/settings.json/",
            "/home/alice/.claude/C:/evil.json",
            "/home/alice/.claude/settings.json\n",
            "/home/alice/.claude/set\0tings.json",
            "",
        ] {
            let error = check_plan_path(&roots, Path::new(bad)).expect_err(bad);
            assert_eq!(error.code, ErrorCode::UnsafePath, "{bad}");
        }

        // A mirror context on a Windows test host (no Linux root at all)
        // keeps host-absolute containment and still refuses traversal.
        #[cfg(windows)]
        {
            let mirror_root = PathBuf::from(r"C:\Users\zed-fixture\AppData\Local\Temp\mirror-home");
            let mirror_path = mirror_root.join(".claude").join("settings.json");
            assert!(check_plan_path(std::slice::from_ref(&mirror_root), &mirror_path).is_ok());
            let escape = PathBuf::from(format!(r"{}\..\escape", mirror_root.display()));
            assert!(check_plan_path(std::slice::from_ref(&mirror_root), &escape).is_err());
        }
    }

    #[test]
    fn a_verified_linux_logical_home_passes_plan_path_validation() {
        let temp = test_tempdir();
        let ctx = context_at(
            "claude-code",
            &PathBuf::from(HOME),
            &temp.path().join("state"),
        );
        let k = key();
        let c = catalog(&k);
        let plan = adapters::plan_with_view(&ctx, &wire(&k, &c), None, &AbsentReads)
            .expect("a verified Linux logical home is a valid WSL plan root");
        assert_eq!(plan.writes.len(), 1);
        assert_eq!(
            plan.writes[0].path,
            PathBuf::from(HOME).join(".claude").join("settings.json")
        );
    }

    #[test]
    fn world_reads_refuse_windows_external_and_traversal_spellings() {
        let distro = WslDistro {
            name: "Ubuntu".to_owned(),
            registration_guid: GUID.to_owned(),
            home: HOME.to_owned(),
        };
        // `logical_of_view` is the production adapter-view mapping and works
        // without a Windows transport: a drive, UNC, relative or traversing
        // spelling must fail before any world operation runs.
        let world = crate::setup::fsops::WindowsWslWorld::new();
        let reads = WorldReads::new(&world, &distro);
        for bad in [
            "C:/home/alice/.claude/settings.json",
            r"C:\home\alice\.claude\settings.json",
            r"\\wsl.localhost\Ubuntu\home\alice\.claude\settings.json",
            "//wsl.localhost/Ubuntu/home/alice/.claude/settings.json",
            "/etc/passwd",
            "/etc/grok/requirements.toml",
            r"\etc\grok\requirements.toml",
            "/etc/antigravity/admin_settings.json",
            r"/home/alice\..\..\etc\passwd",
            "/home/alice/../escape",
            r"\home\alice\..\etc\passwd",
            "relative/.claude/settings.json",
        ] {
            let error = reads.read_optional(Path::new(bad)).expect_err(bad);
            assert_eq!(error.code, ErrorCode::UnsafePath, "{bad}");
            let error = reads.probe(Path::new(bad)).expect_err(bad);
            assert_eq!(error.code, ErrorCode::UnsafePath, "{bad}");
        }
        // The legitimate Windows-joined adapter spelling still maps to its
        // canonical logical Linux path.
        let logical = world
            .logical_of_view(&distro, Path::new(r"/home/alice\.claude\settings.json"))
            .expect("windows-joined logical path maps");
        assert_eq!(logical, format!("{HOME}/.claude/settings.json"));
    }

    #[test]
    fn existing_mirror_wsl_tests_still_use_the_native_plan_path() {
        // `plan_with_record` remains the native/mirror entry so the existing
        // synthetic world tests are unchanged; the WSL transaction owner moves
        // to `plan_with_view` with `WorldReads` to route every read through the
        // world. This asserts the native bridge stays available.
        let (temp, world) = fixture();
        let mirror_home = world.view_home("Ubuntu");
        let logical = format!("{HOME}/.claude/settings.json");
        world.write_file("Ubuntu", &logical, b"{}\n", 0o600);
        let ctx = TargetContext {
            client: ClientId::parse("claude-code").expect("client"),
            scope: Scope::wsl("Ubuntu").expect("scope"),
            home: mirror_home,
            state_root: temp.path().join("state"),
            platform: Platform::Linux,
            dirs: BTreeMap::new(),
            hosted: false,
        };
        let k = key();
        let c = catalog(&k);
        let plan = adapters::plan_with_record(&ctx, &wire(&k, &c), None).expect("plan");
        assert_eq!(plan.writes.len(), 1);
        // Target::wsl is only referenced to keep the WSL scope contract in view.
        assert!(Target::wsl("claude-code", "Ubuntu").is_ok());
    }

    #[test]
    fn protective_read_view_guards_accept_only_the_fixed_paths() {
        let (temp, world) = fixture();
        let distro = world.distro("Ubuntu", false).expect("distro");
        let reads = WorldReads::new(&world, &distro);
        let mirror_home = world.view_home("Ubuntu");

        // The Grok system policy guard accepts only the one fixed path, in
        // its exact canonical Linux spelling.
        for bad in [
            "/etc/other/requirements.toml",
            r"\etc\grok\requirements.toml",
            "/etc/grok/requirements.toml/",
            "C:/etc/grok/requirements.toml",
        ] {
            assert_eq!(
                reads
                    .grok_system_requirements(Path::new(bad))
                    .unwrap_err()
                    .code,
                ErrorCode::UnsafePath,
                "{bad}"
            );
        }
        assert_eq!(
            reads
                .grok_system_requirements(Path::new(
                    crate::setup::fsops::GROK_SYSTEM_REQUIREMENTS_PATH
                ))
                .expect("fixed Grok path is allowed to reach the world"),
            None
        );

        // The Antigravity admin guard accepts only the fixed path.
        for bad in [
            "/etc/antigravity/other.json",
            r"\etc\antigravity\admin_settings.json",
            "/etc/antigravity/admin_settings.json/",
            "C:/etc/antigravity/admin_settings.json",
        ] {
            assert_eq!(
                reads
                    .antigravity_admin_settings_present(Path::new(bad))
                    .unwrap_err()
                    .code,
                ErrorCode::UnsafePath,
                "{bad}"
            );
        }
        assert!(
            !reads
                .antigravity_admin_settings_present(Path::new(
                    crate::setup::fsops::ANTIGRAVITY_ADMIN_SETTINGS_PATH
                ))
                .expect("fixed admin path is allowed to reach the world")
        );

        // The Goose proof accepts only the fixed provider folder below home.
        let wrong_dir = mirror_home.join(".config").join("goose");
        assert_eq!(
            reads.goose_custom_providers(&wrong_dir).unwrap_err().code,
            ErrorCode::UnsafePath
        );
        let fixed_dir = mirror_home
            .join(".config")
            .join("goose")
            .join("custom_providers");
        assert_eq!(
            reads
                .goose_custom_providers(&fixed_dir)
                .expect("fixed Goose folder is allowed to reach the world"),
            None
        );

        // The environment presence proof reaches only the bound world.
        assert_eq!(
            reads
                .antigravity_gateway_env_presence()
                .expect("synthetic world answers absence"),
            crate::setup::fsops::AntigravityGatewayEnvPresence::Absent
        );
        let _ = temp;
    }
}
