//! Offline Fluent resources. A locale is compiled into the binary, but only
//! parsed when selected. The UI retains its existing borrowed-label API.
use std::collections::HashMap;
use std::sync::OnceLock;

use fluent_bundle::{FluentArgs, FluentResource, concurrent::FluentBundle};
use fluent_syntax::ast::Entry;
use unic_langid::LanguageIdentifier;

struct Locale {
    tag: &'static str,
    preference: &'static str,
    name: &'static str,
    prefix: &'static str,
    aliases: &'static [&'static str],
    resources: &'static [&'static str],
    messages: OnceLock<Messages>,
}

macro_rules! languages {
    ($( $variant:ident => ($tag:literal, $preference:literal, $name:literal,
        $prefix:literal, $aliases:expr, $resources:expr), )+) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Language { $( $variant, )+ }

        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub enum LanguageSetting { #[default] System, $( $variant, )+ }

        impl Language {
            pub const ALL: &'static [Self] = &[$( Self::$variant, )+];

            fn locale(self) -> &'static Locale {
                static LOCALES: [Locale; Language::ALL.len()] = [$( Locale {
                    tag: $tag, preference: $preference, name: $name, prefix: $prefix,
                    aliases: $aliases, resources: $resources, messages: OnceLock::new(),
                }, )+];
                &LOCALES[self as usize]
            }

            pub fn setting(self) -> LanguageSetting {
                match self { $( Self::$variant => LanguageSetting::$variant, )+ }
            }
        }

        impl LanguageSetting {
            pub const ALL: &'static [Self] = &[Self::System, $( Self::$variant, )+];

            pub fn resolve(self, system: Language) -> Language {
                match self {
                    Self::System => system,
                    $( Self::$variant => Language::$variant, )+
                }
            }
        }
    };
}

include!(concat!(env!("OUT_DIR"), "/locales.rs"));

impl LanguageSetting {
    pub fn preference(self) -> &'static str {
        match self {
            Self::System => "system",
            _ => self.resolve(Language::English).locale().preference,
        }
    }

    pub fn from_preference(value: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|setting| setting.preference() == value)
    }
}

impl Language {
    pub fn tag(self) -> &'static str {
        self.locale().tag
    }

    pub fn name(self) -> &'static str {
        self.locale().name
    }

    pub fn web_prefix(self) -> &'static str {
        self.locale().prefix
    }

    fn messages(self) -> &'static Messages {
        let locale = self.locale();
        locale.messages.get_or_init(|| Messages::load(locale))
    }

    pub(super) fn label(self, key: &'static str) -> &'static str {
        self.messages()
            .labels
            .get(key)
            .or_else(|| Self::English.messages().labels.get(key))
            .map(String::as_str)
            .unwrap_or(key)
    }

    pub(super) fn format(self, key: &'static str, args: &FluentArgs<'_>) -> String {
        self.messages()
            .render(key, Some(args))
            .or_else(|| Self::English.messages().render(key, Some(args)))
            .unwrap_or_else(|| key.to_owned())
    }
}

struct Messages {
    bundle: FluentBundle<FluentResource>,
    labels: HashMap<String, String>,
}

impl Messages {
    fn load(locale: &Locale) -> Self {
        let id: LanguageIdentifier = locale.tag.parse().expect("locale tag from manifest");
        let mut bundle = FluentBundle::new_concurrent(vec![id]);
        // The supported scripts are left-to-right. Do not introduce invisible
        // characters into file names, labels or version numbers.
        bundle.set_use_isolating(false);
        let mut keys = Vec::new();
        for content in locale.resources {
            // CI validates complete bundles. At runtime retain any valid messages
            // and let the English fallback cover an invalid translation.
            let resource = FluentResource::try_new((*content).to_owned())
                .unwrap_or_else(|(partial, _)| partial);
            for entry in resource.entries() {
                if let Entry::Message(message) = entry {
                    keys.push(message.id.name.to_owned());
                }
            }
            let _ = bundle.add_resource(resource);
        }
        let mut messages = Self {
            bundle,
            labels: HashMap::new(),
        };
        // Only cache translations independent of arguments. User data and
        // runtime error details are formatted on demand and never retained.
        for key in keys {
            if let Some(label) = messages.render(&key, None) {
                messages.labels.insert(key, label);
            }
        }
        messages
    }

    fn render(&self, key: &str, args: Option<&FluentArgs<'_>>) -> Option<String> {
        let pattern = self.bundle.get_message(key)?.value()?;
        let mut errors = Vec::new();
        let text = self.bundle.format_pattern(pattern, args, &mut errors);
        (errors.is_empty() && !text.is_empty()).then(|| text.into_owned())
    }
}

/// Resolve one operating-system language at a time, in preference order.
/// Explicit scripts take precedence over regions (e.g. zh-Hans-HK).
pub fn language_from_preferences(preferred: impl IntoIterator<Item = impl AsRef<str>>) -> Language {
    preferred
        .into_iter()
        .find_map(|value| {
            let normalized = value
                .as_ref()
                .trim()
                .split(['.', '@'])
                .next()?
                .replace('_', "-");
            // Unicode locale keywords and private-use extensions do not affect
            // UI language, and are not part of a Unicode LanguageIdentifier.
            let base_tag = normalized
                .split('-')
                .take_while(|part| part.len() != 1)
                .collect::<Vec<_>>()
                .join("-");
            let id: LanguageIdentifier = base_tag.parse().ok()?;
            let lookup = |tag: &str| {
                Language::ALL.iter().copied().find(|language| {
                    language.tag().eq_ignore_ascii_case(tag)
                        || language
                            .locale()
                            .aliases
                            .iter()
                            .any(|alias| alias.eq_ignore_ascii_case(tag))
                })
            };
            let base = id.language;
            lookup(&id.to_string())
                .or_else(|| {
                    id.script
                        .and_then(|script| lookup(&format!("{base}-{script}")))
                })
                .or_else(|| {
                    id.region
                        .and_then(|region| lookup(&format!("{base}-{region}")))
                })
                .or_else(|| lookup(base.as_str()))
        })
        .unwrap_or(Language::English)
}

pub fn detect_system_language() -> Language {
    language_from_preferences(sys_locale::get_locales())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn message_keys(language: Language) -> BTreeSet<String> {
        let mut keys = BTreeSet::new();
        for resource in language.locale().resources {
            let resource = FluentResource::try_new((*resource).to_owned()).expect("valid FTL");
            for entry in resource.entries() {
                if let Entry::Message(message) = entry {
                    assert!(message.value.is_some());
                    assert!(
                        keys.insert(message.id.name.to_owned()),
                        "duplicate {}",
                        message.id.name
                    );
                }
            }
        }
        keys
    }

    #[test]
    fn every_registered_language_renders_all_messages_without_fallback() {
        let english = message_keys(Language::English);
        for &language in Language::ALL {
            assert_eq!(message_keys(language), english, "{}", language.tag());
            let messages = language.messages();
            let mut args = FluentArgs::new();
            for resource in language.locale().resources {
                for suffix in resource.split('$').skip(1) {
                    let name = suffix
                        .split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
                        .next()
                        .unwrap();
                    args.set(name, 2);
                }
            }
            for key in &english {
                assert!(
                    messages.render(key, Some(&args)).is_some(),
                    "{} {key}",
                    language.tag()
                );
            }
        }
    }

    #[test]
    fn the_setup_button_never_shares_its_name_with_the_settings_page() {
        for &language in Language::ALL {
            let args = FluentArgs::new();
            assert_ne!(
                language.format("desktop-button-replace", &args),
                language.format("shared-settings", &args),
                "{}",
                language.tag()
            );
        }
    }

    #[test]
    fn locale_plural_categories_and_placeholders_are_resolved_by_fluent() {
        use Language::*;
        for (language, one, multiple) in [
            (English, "1 model", "2 models"),
            (Chinese, "1 个模型", "2 个模型"),
            (ZhHant, "1 個模型", "2 個模型"),
            (Ja, "1 件のモデル", "2 件のモデル"),
            (Ko, "모델 1개", "모델 2개"),
            (Es, "1 modelo", "2 modelos"),
            (PtBr, "1 modelo", "2 modelos"),
            (De, "1 Modell", "2 Modelle"),
            (Fr, "1 modèle", "2 modèles"),
        ] {
            let mut args = FluentArgs::new();
            args.set("count", 1);
            assert_eq!(language.format("shared-count", &args), one);
            args.set("count", 2);
            assert_eq!(language.format("shared-count", &args), multiple);

            let path = "home/é/例/{user}.json";
            args.set("file", path);
            args.set("line", 42);
            let message = language.format("desktop-error-invalid-config-line", &args);
            assert!(
                message.contains(path) && message.contains("42"),
                "{message}"
            );
        }
    }
}
