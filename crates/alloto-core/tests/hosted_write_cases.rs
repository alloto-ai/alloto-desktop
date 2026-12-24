//! The tests that write client settings run on a hosted Mac only, and that job
//! rejects any case missing from its own list. A rename shows up here instead,
//! on every machine.

use std::{collections::BTreeSet, fs, path::Path};

#[test]
fn the_hosted_mac_lists_every_isolated_write_test() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |path: &str| fs::read_to_string(root.join(path)).expect(path);

    let mut written = BTreeSet::new();
    for file in ["execute", "fsops", "store"] {
        let source = read(&format!("crates/alloto-core/src/setup/{file}.rs"));
        let (mut module, mut isolated) = ("", false);
        for line in source.lines() {
            if let Some(name) = line
                .strip_prefix("mod ")
                .and_then(|rest| rest.strip_suffix(" {"))
            {
                module = name;
            }
            let line = line.trim();
            isolated |= line.starts_with("#[ignore") && line.contains("OS-level isolation");
            if isolated
                && let Some((name, _)) = line.strip_prefix("fn ").and_then(|f| f.split_once('('))
            {
                written.insert(format!("setup::{file}::{module}::{name}"));
                isolated = false;
            }
        }
    }

    let workflow = read(".github/workflows/desktop-probe.yml");
    let listed: BTreeSet<_> = workflow
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("setup::"))
        .map(str::to_owned)
        .collect();

    assert!(!written.is_empty(), "no isolated write test was found");
    assert_eq!(
        listed, written,
        "update the EXPECTED list in .github/workflows/desktop-probe.yml"
    );
}
