//! The tests that write client settings run on a hosted Mac only, and that job
//! rejects any case missing from its own list. A rename shows up here instead,
//! on every machine.

use std::{collections::BTreeSet, fs, path::Path};

// Include both inline test modules and separate module files, even when
// their platform cfg excludes them from the current machine's binary.
fn collect_isolated(dir: &Path, prefix: &str, written: &mut BTreeSet<String>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            let name = entry.file_name();
            collect_isolated(
                &path,
                &format!("{prefix}::{}", name.to_str().unwrap()),
                written,
            );
            continue;
        }
        if !kind.is_file() || path.extension().is_none_or(|ext| ext != "rs") {
            continue;
        }
        let file = match path.file_stem().unwrap().to_str().unwrap() {
            "mod" => prefix.to_owned(),
            stem => format!("{prefix}::{stem}"),
        };
        let source = fs::read_to_string(&path).unwrap();
        let mut module = file.clone();
        let mut isolated = false;
        for line in source.lines() {
            if let Some(name) = line
                .strip_prefix("mod ")
                .and_then(|rest| rest.strip_suffix(" {"))
            {
                module = format!("{file}::{name}");
            } else if line == "}" {
                module.clone_from(&file);
            }
            let line = line.trim();
            isolated |= line.starts_with("#[ignore") && line.contains("OS-level isolation");
            if isolated
                && let Some((name, _)) = line.strip_prefix("fn ").and_then(|f| f.split_once('('))
            {
                written.insert(format!("{module}::{name}"));
                isolated = false;
            }
        }
    }
}

#[test]
fn the_hosted_mac_lists_every_isolated_write_test() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut written = BTreeSet::new();
    collect_isolated(
        &root.join("crates/alloto-core/src/setup"),
        "setup",
        &mut written,
    );
    let workflow = fs::read_to_string(root.join(".github/workflows/desktop-probe.yml")).unwrap();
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
