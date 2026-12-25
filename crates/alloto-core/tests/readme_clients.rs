use std::collections::HashSet;

use alloto_core::CLIENTS;

const README: &str = include_str!("../../../README.md");
const START_MARKER: &str = "<!-- clients:start -->";
const END_MARKER: &str = "<!-- clients:end -->";

fn readme_client_names() -> Vec<&'static str> {
    let mut names = Vec::new();
    let mut inside = false;
    let mut saw_start = false;
    let mut saw_end = false;

    for line in README.lines() {
        let line = line.trim();
        if line == START_MARKER {
            assert!(!saw_start, "duplicate {START_MARKER}");
            saw_start = true;
            inside = true;
            continue;
        }
        if line == END_MARKER {
            assert!(inside, "{END_MARKER} without {START_MARKER}");
            saw_end = true;
            inside = false;
            continue;
        }
        if inside {
            let name = line
                .strip_prefix("- ")
                .unwrap_or_else(|| panic!("client list line is not a '- ' item: {line:?}"));
            names.push(name.trim());
        }
    }

    assert!(saw_start, "README is missing {START_MARKER}");
    assert!(saw_end, "README is missing {END_MARKER}");
    names
}

#[test]
fn readme_lists_exactly_the_registered_clients_in_order() {
    let listed = readme_client_names();
    let registered: Vec<&str> = CLIENTS.iter().map(|client| client.display_name).collect();

    assert_eq!(
        listed, registered,
        "README client list must match alloto_core::CLIENTS exactly"
    );
    assert_eq!(
        listed.len(),
        CLIENTS.len(),
        "the client registry and README list agree on size"
    );
}

#[test]
fn registered_clients_have_unique_non_empty_ids_and_names() {
    let mut ids = HashSet::new();
    let mut names = HashSet::new();

    for client in CLIENTS {
        assert!(!client.id.trim().is_empty(), "empty client id");
        assert!(
            !client.display_name.trim().is_empty(),
            "empty display name for {}",
            client.id
        );
        assert!(ids.insert(client.id), "duplicate client id {}", client.id);
        assert!(
            names.insert(client.display_name),
            "duplicate display name {}",
            client.display_name
        );
    }
}
