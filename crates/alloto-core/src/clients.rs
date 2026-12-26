//! The single source of truth for the clients Alloto Desktop targets.
//!
//! `README.md` must list exactly these display names, in this order. The
//! `readme_clients` integration test enforces that contract so the public
//! client list cannot drift away from the code.

/// One client Alloto Desktop will configure in later milestones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientSpec {
    /// Stable identifier used by configuration code and tests.
    pub id: &'static str,
    /// Human-readable name. Product names are not translated.
    pub display_name: &'static str,
}

/// The clients listed in the README.
pub const CLIENTS: [ClientSpec; 26] = [
    ClientSpec {
        id: "claude-code",
        display_name: "Claude Code",
    },
    ClientSpec {
        id: "claude-desktop",
        display_name: "Claude 桌面端",
    },
    ClientSpec {
        id: "codex",
        display_name: "ChatGPT 客户端 / Codex",
    },
    ClientSpec {
        id: "deepseek-harness",
        display_name: "DeepSeek Harness",
    },
    ClientSpec {
        id: "opencode",
        display_name: "OpenCode",
    },
    ClientSpec {
        id: "kilo-code",
        display_name: "Kilo Code",
    },
    ClientSpec {
        id: "cline",
        display_name: "Cline",
    },
    ClientSpec {
        id: "cursor",
        display_name: "Cursor",
    },
    ClientSpec {
        id: "cherry-studio",
        display_name: "Cherry Studio",
    },
    ClientSpec {
        id: "openclaw",
        display_name: "OpenClaw",
    },
    ClientSpec {
        id: "hermes-agent",
        display_name: "Hermes Agent",
    },
    ClientSpec {
        id: "codebuddy",
        display_name: "CodeBuddy",
    },
    ClientSpec {
        id: "workbuddy",
        display_name: "WorkBuddy",
    },
    ClientSpec {
        id: "pi",
        display_name: "pi",
    },
    ClientSpec {
        id: "qwen-code",
        display_name: "Qwen Code",
    },
    ClientSpec {
        id: "copilot-cli",
        display_name: "Copilot CLI",
    },
    ClientSpec {
        id: "antigravity",
        display_name: "Antigravity",
    },
    ClientSpec {
        id: "zed",
        display_name: "Zed",
    },
    ClientSpec {
        id: "kimi-code",
        display_name: "Kimi Code",
    },
    ClientSpec {
        id: "grok-build",
        display_name: "Grok Build",
    },
    ClientSpec {
        id: "omp",
        display_name: "oh-my-pi",
    },
    ClientSpec {
        id: "goose",
        display_name: "Goose",
    },
    ClientSpec {
        id: "openhands",
        display_name: "OpenHands",
    },
    ClientSpec {
        id: "zoo-code",
        display_name: "Zoo Code",
    },
    ClientSpec {
        id: "qoder",
        display_name: "Qoder",
    },
    ClientSpec {
        id: "strix",
        display_name: "Strix",
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_one_clients_are_registered() {
        let ids: Vec<&str> = CLIENTS.iter().map(|client| client.id).collect();
        for id in ["kilo-code", "pi", "openclaw", "codebuddy", "workbuddy"] {
            assert!(ids.contains(&id), "{id}");
        }
    }

    #[test]
    fn batch_two_clients_are_registered_in_brief_order() {
        let ids: Vec<&str> = CLIENTS.iter().map(|client| client.id).collect();
        let start = ids
            .iter()
            .position(|id| *id == "qwen-code")
            .expect("Qwen Code is registered");
        assert_eq!(
            &ids[start..start + 6],
            [
                "qwen-code",
                "copilot-cli",
                "antigravity",
                "zed",
                "kimi-code",
                "grok-build"
            ]
        );
    }

    #[test]
    fn batch_three_clients_keep_hermes_order_and_append_omp_and_goose() {
        let ids: Vec<&str> = CLIENTS.iter().map(|client| client.id).collect();
        assert_eq!(
            &ids[ids.len() - 6..ids.len() - 4],
            ["omp", "goose"],
            "batch 3 sits before the appended batch 4 manual clients"
        );
        let hermes = ids
            .iter()
            .position(|id| *id == "hermes-agent")
            .expect("Hermes Agent retains its existing registry position");
        // Removing Roo Code shifts every later client one place forward.
        assert_eq!(hermes, 10);
        assert!(hermes < ids.len() - 3);
        let omp = CLIENTS.iter().find(|client| client.id == "omp").unwrap();
        assert_eq!(omp.display_name, "oh-my-pi");
        let goose = CLIENTS.iter().find(|client| client.id == "goose").unwrap();
        assert_eq!(goose.display_name, "Goose");
        let hermes = CLIENTS
            .iter()
            .find(|client| client.id == "hermes-agent")
            .unwrap();
        assert_eq!(hermes.display_name, "Hermes Agent");
    }

    #[test]
    fn batch_four_replaces_roo_code_and_appends_manual_clients() {
        let ids: Vec<&str> = CLIENTS.iter().map(|client| client.id).collect();
        assert!(
            !ids.contains(&"roo-code"),
            "Roo Code is archived and removed"
        );
        assert_eq!(ids.len(), 26);
        assert_eq!(
            &ids[ids.len() - 4..],
            ["openhands", "zoo-code", "qoder", "strix"]
        );
        let names: Vec<&str> = CLIENTS[CLIENTS.len() - 4..]
            .iter()
            .map(|client| client.display_name)
            .collect();
        assert_eq!(names, ["OpenHands", "Zoo Code", "Qoder", "Strix"]);
        let mut unique = ids.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), ids.len(), "registered client ids stay unique");
    }
}
