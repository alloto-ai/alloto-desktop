//! Shared between the app build and its standalone headless UI harness.
//! Translators add a locale to the manifest and supply the same FTL modules
//! as English. No language list is maintained in the application.
use std::fmt::Write;
use std::path::Path;
use std::{env, fs};

pub fn generate() {
    let root = Path::new("../../i18n");
    println!("cargo:rerun-if-changed={}", root.display());
    let manifest = fs::read_to_string(root.join("locales.json")).expect("read locale manifest");
    let languages: Vec<serde_json::Value> =
        serde_json::from_str(&manifest).expect("parse locale manifest");
    let mut output = String::from("languages! {\n");
    let mut files: Vec<_> = fs::read_dir(root.join("en"))
        .expect("English resources")
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|file| file.ends_with(".ftl"))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "missing Fluent modules");
    for language in languages {
        let tag = language["tag"].as_str().expect("tag");
        let name = language["name"].as_str().expect("name");
        let path = language["path"].as_str().expect("path");
        let aliases: Vec<_> = language["aliases"]
            .as_array()
            .expect("aliases")
            .iter()
            .map(|v| v.as_str().expect("locale alias"))
            .collect();
        assert!(tag.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'));
        // Keep the old enum names and v1 preferences wire values.
        let (variant, stored) = match tag {
            "en" => ("English".to_owned(), "english"),
            "zh-Hans" => ("Chinese".to_owned(), "chinese"),
            _ => (
                tag.split('-')
                    .map(|part| {
                        let mut chars = part.chars();
                        let first = chars
                            .next()
                            .expect("nonempty language subtag")
                            .to_ascii_uppercase();
                        format!("{first}{}", chars.as_str().to_ascii_lowercase())
                    })
                    .collect(),
                tag,
            ),
        };
        let prefix = if path.is_empty() {
            String::new()
        } else {
            format!("/{path}")
        };
        writeln!(
            output,
            "{variant} => ({tag:?}, {stored:?}, {name:?}, {prefix:?}, &{aliases:?}, &["
        )
        .unwrap();
        for file in &files {
            let relative = format!("/../../i18n/{tag}/{file}");
            writeln!(
                output,
                r#"include_str!(concat!(env!("CARGO_MANIFEST_DIR"), {relative:?})),"#
            )
            .unwrap();
        }
        output.push_str("]),\n");
    }
    output.push_str("}\n");
    fs::write(
        Path::new(&env::var_os("OUT_DIR").unwrap()).join("locales.rs"),
        output,
    )
    .expect("generate desktop locale registry");
}
