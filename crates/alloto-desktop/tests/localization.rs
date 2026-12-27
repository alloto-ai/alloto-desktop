//! Keep untranslated labels out of the views. Inspect Rust expressions, not
//! comments, snapshots or selectors. A product identifier can stay verbatim.
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use syn::visit::{self, Visit};
use syn::{Expr, ExprLit, Lit};

#[derive(Default)]
struct CopyCheck {
    literals: BTreeSet<String>,
    calls: BTreeMap<String, BTreeSet<String>>,
}

fn is_product_or_format(value: &str) -> bool {
    matches!(
        value,
        "Alloto"
            | "Claude"
            | "Codex"
            | "DeepSeek"
            | "GPT"
            | "Cline"
            | "Cursor"
            | "OpenHands"
            | "Qoder"
            | "Zoo Code"
            | "Base URL"
            | "WSL · {distro}"
            | "ManualConfig"
            | "ApiKey(••••)"
            | "{year:04}-{month:02}-{day:02} {hour:02}:{minute:02} UTC"
    )
}

impl CopyCheck {
    fn inspect(&mut self, value: &str, label_argument: bool) {
        if is_product_or_format(value) {
            return;
        }
        // Strip placeholders; the remaining words in a format string are copy.
        let mut nested = false;
        let plain: String = value
            .chars()
            .filter(|&c| match c {
                '{' => {
                    nested = true;
                    false
                }
                '}' => {
                    nested = false;
                    false
                }
                _ => !nested,
            })
            .collect();
        let plain = plain.trim();
        let phrase = plain.chars().any(char::is_alphabetic)
            && (label_argument
                || plain.contains(char::is_whitespace)
                || plain.chars().any(|c| c.is_alphabetic() && !c.is_ascii())
                || (plain.starts_with(char::is_uppercase)
                    && plain.chars().all(char::is_alphabetic)));
        if phrase {
            self.literals.insert(value.to_owned());
        }
    }

    fn label(&mut self, expr: Option<&Expr>) {
        if let Some(Expr::Lit(ExprLit {
            lit: Lit::Str(s), ..
        })) = expr
        {
            self.inspect(&s.value(), true);
        }
    }
}

impl<'ast> Visit<'ast> for CopyCheck {
    fn visit_attribute(&mut self, _: &'ast syn::Attribute) {}

    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        if item.ident != "tests" {
            visit::visit_item_mod(self, item);
        }
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        // Native font family names are platform identifiers.
        if item.sig.ident != "mono" && item.sig.ident != "sans" {
            visit::visit_item_fn(self, item);
        }
    }

    fn visit_expr_lit(&mut self, expr: &'ast ExprLit) {
        if let Lit::Str(s) = &expr.lit {
            self.inspect(&s.value(), false);
        }
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if call.method == "expect" {
            self.visit_expr(&call.receiver);
            return;
        }
        if call.method == "child" {
            self.label(call.args.first());
        }
        visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let Expr::Path(name) = call.func.as_ref() {
            match name
                .path
                .segments
                .last()
                .unwrap()
                .ident
                .to_string()
                .as_str()
            {
                "primary" | "outline" | "quiet" | "notice_bar" | "notice_with" => {
                    self.label(call.args.get(1))
                }
                "action" | "os_action" | "page_header" | "page_title" | "row_text"
                | "card_header" | "hint" | "chip" => self.label(call.args.first()),
                "new" if name.path.segments.first().unwrap().ident == "Menu" => {
                    self.label(call.args.first())
                }
                _ => {}
            }
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        use syn::punctuated::Punctuated;
        let name = &mac.path.segments.last().unwrap().ident;
        let parse = Punctuated::<Expr, syn::Token![,]>::parse_terminated;
        if name == "message" {
            let values = mac.parse_body_with(parse).unwrap();
            let Expr::Lit(ExprLit {
                lit: Lit::Str(id), ..
            }) = &values[1]
            else {
                panic!("FTL message ID")
            };
            let arguments = values
                .iter()
                .skip(2)
                .map(|arg| {
                    let Expr::Path(path) = arg else {
                        panic!("named FTL argument")
                    };
                    path.path.get_ident().unwrap().to_string()
                })
                .collect::<BTreeSet<_>>();
            if let Some(previous) = self.calls.insert(id.value(), arguments.clone()) {
                assert_eq!(
                    previous,
                    arguments,
                    "inconsistent arguments for {}",
                    id.value()
                );
            }
        } else if matches!(
            name.to_string().as_str(),
            "format" | "format_args" | "vec" | "concat"
        ) && let Ok(values) = mac.parse_body_with(parse)
        {
            for expr in values {
                self.visit_expr(&expr);
            }
        }
    }
}

fn check_source(source: &str) -> CopyCheck {
    let mut check = CopyCheck::default();
    check.visit_file(&syn::parse_file(source).expect("parse UI source"));
    check
}

// Check the Rust side of every ID and argument contract too. Comparing the
// locales to one another cannot detect a renamed Rust parameter.
fn english_keys() -> BTreeMap<String, BTreeSet<String>> {
    let mut messages = BTreeMap::new();
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../i18n/en");
    for file in fs::read_dir(base).unwrap() {
        let path = file.unwrap().path();
        if !path.extension().is_some_and(|ext| ext == "ftl") {
            continue;
        }
        let mut id = String::new();
        for line in fs::read_to_string(path).unwrap().lines() {
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with(char::is_alphabetic)
                && let Some((key, _)) = line.split_once('=')
            {
                id = key.trim().to_owned();
            }
            let args = messages.entry(id.clone()).or_insert_with(BTreeSet::new);
            for suffix in line.split('$').skip(1) {
                let name = suffix
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .next()
                    .unwrap();
                if !name.is_empty() {
                    args.insert(name.to_owned());
                }
            }
        }
    }
    messages
}

#[test]
fn views_use_translations_for_user_facing_text() {
    let ui = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/ui");
    let mut paths = ["app.rs", "menu.rs", "copy.rs", "model.rs", "contract.rs"]
        .map(|file| ui.join(file))
        .to_vec();
    for module in ["app", "model"] {
        paths.extend(
            fs::read_dir(ui.join(module))
                .unwrap()
                .map(|entry| entry.unwrap().path()),
        );
    }
    let catalog = english_keys();
    let mut references = BTreeSet::new();
    let mut calls = BTreeMap::new();
    let mut failures = Vec::new();
    for path in paths {
        if path.extension().is_some_and(|ext| ext == "rs") {
            let source = fs::read_to_string(&path).unwrap();
            let check = check_source(&source);
            calls.extend(check.calls);
            references.extend(
                source
                    .split('"')
                    .filter(|key| {
                        (key.starts_with("desktop-") || key.starts_with("shared-"))
                            && key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                    })
                    .map(str::to_owned),
            );
            for literal in check.literals {
                failures.push(format!("{}: {literal:?}", path.display()));
            }
        }
    }
    for key in references {
        let expected = catalog
            .get(&key)
            .unwrap_or_else(|| panic!("unknown FTL ID: {key}"));
        assert_eq!(
            &calls.remove(&key).unwrap_or_default(),
            expected,
            "arguments for {key}"
        );
    }
    assert!(
        failures.is_empty(),
        "Move UI text to i18n/*.ftl:\n{}",
        failures.join("\n")
    );
}

#[test]
fn copy_check_distinguishes_text_from_ids_and_test_fixtures() {
    let failures = check_source(
        r#"
        fn render() {
            div().id("save-action").child("submit");
            Button::outline("save", "Save");
            let message = format!("Remaining {count}");
            let localized = "设置";
            vec![Menu::new("menu"), Menu::new(copy.label("desktop-menu-window"))];
            hint("Alloto", theme);
        }
        mod tests { fn snapshot() { div().child("test text"); } }
    "#,
    );
    assert_eq!(
        failures.literals,
        ["submit", "Save", "Remaining {count}", "设置", "menu"]
            .map(String::from)
            .into()
    );
}
