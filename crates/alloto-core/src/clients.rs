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
pub const CLIENTS: [ClientSpec; 23] = [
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
        id: "roo-code",
        display_name: "Roo Code",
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
            &ids[ids.len() - 2..],
            ["omp", "goose"],
            "new clients are appended after the existing registry"
        );
        let hermes = ids
            .iter()
            .position(|id| *id == "hermes-agent")
            .expect("Hermes Agent retains its existing registry position");
        assert_eq!(hermes, 11);
        assert!(hermes < ids.len() - 2);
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
}
