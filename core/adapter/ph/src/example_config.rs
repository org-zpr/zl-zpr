//! The example Zode configuration file, embedded in the binary.
//!
//! `example-zode-config.toml` is the one hand-written description of the
//! Zode config file format: `ph gen-config` prints it, and the repository
//! ships it. The tests below hold it to the config structs in
//! [crate::config], so a key added to (or removed from) the code without a
//! matching change to the example fails the build's tests.

/// Text of `example-zode-config.toml`: every key a Zode config file accepts,
/// each with its documentation block.
pub const EXAMPLE_ZODE_CONFIG: &str = include_str!("../example-zode-config.toml");

#[cfg(test)]
mod test {
    use super::*;
    use crate::config::{
        AuthenticationConfigSection, GlobalConfigSection, InitialLinkSection, NodeConfig,
        NodeConfigSection,
    };
    use std::collections::BTreeSet;

    /// A serde Deserializer whose only job is to receive the `fields`
    /// argument of `deserialize_struct`: the names serde accepts for a
    /// struct. Every path returns an error, so no value is ever built.
    struct FieldNames<'slot>(&'slot mut Option<&'static [&'static str]>);

    impl<'de> serde::Deserializer<'de> for FieldNames<'_> {
        type Error = serde::de::value::Error;

        /// Record the struct's field names, then stop deserializing.
        fn deserialize_struct<V: serde::de::Visitor<'de>>(
            self,
            _name: &'static str,
            fields: &'static [&'static str],
            _visitor: V,
        ) -> Result<V::Value, Self::Error> {
            *self.0 = Some(fields);
            Err(serde::de::Error::custom("field names captured"))
        }

        /// Anything that is not a struct has no field names.
        fn deserialize_any<V: serde::de::Visitor<'de>>(
            self,
            _visitor: V,
        ) -> Result<V::Value, Self::Error> {
            Err(serde::de::Error::custom("not a struct"))
        }

        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
            bytes byte_buf option unit unit_struct newtype_struct seq tuple
            tuple_struct map enum identifier ignored_any
        }
    }

    /// The field names serde accepts for the struct `T`, read from its
    /// `Deserialize` impl without building a `T`. `#[serde(skip)]` fields
    /// are not among them, as they are not accepted in a file either.
    fn serde_field_names<T: serde::de::DeserializeOwned>() -> &'static [&'static str] {
        let mut slot = None;
        // The error is expected: FieldNames always stops after capturing.
        let _ = T::deserialize(FieldNames(&mut slot));
        slot.expect("serde_field_names needs a struct type")
    }

    /// Every table of the config file, by dotted path, with the struct that
    /// describes it. [test_example_section_table_covers_config] fails when
    /// `NodeConfig` gains a section that is not listed here.
    const SECTIONS: &[(&str, fn() -> &'static [&'static str])] = &[
        ("global", serde_field_names::<GlobalConfigSection>),
        ("node", serde_field_names::<NodeConfigSection>),
        ("node.initial_link", serde_field_names::<InitialLinkSection>),
        (
            "authentication",
            serde_field_names::<AuthenticationConfigSection>,
        ),
    ];

    /// If `line` is a commented-out example key (`#` in column 0, optional
    /// spaces, then `key =`), return it with the `#` and those spaces
    /// removed. Documentation lines are indented, so they never match.
    fn uncomment_key_line(line: &str) -> Option<&str> {
        let rest = line.strip_prefix('#')?.trim_start();
        let key_len = rest
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        let after_key = rest[key_len..].trim_start();
        (key_len > 0 && after_key.starts_with('=')).then_some(rest)
    }

    /// The example with every commented-out key turned on.
    fn all_keys_on(text: &str) -> String {
        let lines: Vec<&str> = text
            .lines()
            .map(|line| uncomment_key_line(line).unwrap_or(line))
            .collect();
        lines.join("\n")
    }

    /// The table at dotted `path` in `root`, if there is one.
    fn table_at<'doc>(root: &'doc toml::Table, path: &str) -> Option<&'doc toml::Table> {
        path.split('.')
            .try_fold(root, |table, name| table.get(name)?.as_table())
    }

    /// Whether some line of `text` is the title line of a documentation
    /// block for `key`: after the leading spaces and `#`, the line is the
    /// key, or keys joined by ` / ` (e.g. `relay / initial_link`).
    fn has_title_line(text: &str, key: &str) -> bool {
        text.lines().any(|line| {
            line.trim_start()
                .strip_prefix('#')
                .is_some_and(|title| title.trim().split(" / ").any(|k| k == key))
        })
    }

    /// The example as shipped (commented keys left commented) is a valid
    /// config file.
    #[test]
    fn test_example_as_shipped_parses() {
        let config: NodeConfig =
            toml::from_str(EXAMPLE_ZODE_CONFIG).expect("example must parse as shipped");
        assert!(config.node.unwrap().initial_link.is_some());
    }

    /// Every commented example value is valid, and no key appears twice
    /// (TOML refuses a duplicate key).
    #[test]
    fn test_example_all_keys_on_parses() {
        let _: NodeConfig = toml::from_str(&all_keys_on(EXAMPLE_ZODE_CONFIG))
            .expect("example with every key turned on must parse");
    }

    /// A new top-level section in `NodeConfig` must be added to [SECTIONS].
    #[test]
    fn test_example_section_table_covers_config() {
        let top: BTreeSet<&str> = serde_field_names::<NodeConfig>().iter().copied().collect();
        let table: BTreeSet<&str> = SECTIONS
            .iter()
            .map(|(path, _)| *path)
            .filter(|path| !path.contains('.'))
            .collect();
        assert_eq!(top, table);
    }

    /// Every key the config structs accept is in the example, and every key
    /// of a section has a documentation block titled with its name. The
    /// keys of a nested table (`node.initial_link`) are documented inside
    /// their parent key's block.
    #[test]
    fn test_example_documents_every_field() {
        let on: toml::Table = toml::from_str(&all_keys_on(EXAMPLE_ZODE_CONFIG))
            .expect("example with every key turned on must parse");
        for (path, fields) in SECTIONS {
            let table = table_at(&on, path)
                .unwrap_or_else(|| panic!("example has no [{path}] table"));
            let in_file: BTreeSet<&str> = table.keys().map(String::as_str).collect();
            let in_code: BTreeSet<&str> = fields().iter().copied().collect();
            assert_eq!(
                in_file, in_code,
                "[{path}]: keys in the example (left) differ from the config struct (right)"
            );
            if !path.contains('.') {
                for key in in_code {
                    assert!(
                        has_title_line(EXAMPLE_ZODE_CONFIG, key),
                        "[{path}] {key} has no documentation block titled `# {key}`"
                    );
                }
            }
        }
    }
}
