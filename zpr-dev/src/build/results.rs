//! Recognises test results and compile lines in the output of build and test
//! child processes (spec-003 §4). The timings recorder and the dashboard state
//! both interpret child output through this one module.
//!
//! The formats parsed here (libtest's human output, `go test`'s package
//! summary lines, the visa-service script runner's markers, cargo's
//! `Compiling` lines) are not stable contracts, so parsing is best-effort: a
//! line that does not match a known form is ignored (`None`), never an error.

use std::str::Chars;

/// The result of one test, or of one Go package's tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Passed,
    Failed,
    Ignored,
}

/// What one line of child output reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Parsed {
    /// One libtest test, or one Go package (`go test` without `-v` reports
    /// per package, not per test).
    Test { name: String, outcome: Outcome },
    /// The visa-service script runner's `==== TRY <script> ====` marker.
    ScriptStarted(String),
    /// The crate name from cargo's `Compiling <crate> v<version> ...` line.
    Compiling(String),
}

/// Removes ANSI escape sequences (CSI such as colours, OSC such as window
/// titles, and two-character escapes) and every other control character
/// except tab, including the `\r` of progress redraws.
pub fn strip_ansi(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            skip_escape(&mut chars);
        } else if c == '\t' || !c.is_control() {
            out.push(c);
        }
    }
    out
}

/// Consumes the rest of an escape sequence whose ESC has just been read. An
/// unterminated sequence consumes the rest of the line.
fn skip_escape(chars: &mut Chars) {
    match chars.next() {
        // CSI: parameter and intermediate bytes, ended by one final byte
        // in `@`..=`~`.
        Some('[') => {
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
        }
        // OSC: ended by BEL or by ST (ESC `\`).
        Some(']') => {
            while let Some(c) = chars.next() {
                if c == '\x07' {
                    break;
                }
                if c == '\x1b' {
                    chars.next();
                    break;
                }
            }
        }
        // nF escapes such as `ESC ( B`: intermediate bytes in ` `..=`/`,
        // ended by one final byte.
        Some(c) if (' '..='/').contains(&c) => {
            for c in chars.by_ref() {
                if !(' '..='/').contains(&c) {
                    break;
                }
            }
        }
        // Any other escape is ESC plus one character, already consumed.
        _ => {}
    }
}

/// The text a terminal would show for one line of child output: ANSI
/// escapes stripped and, for a line holding `\r` progress redraws, its last
/// frame with visible text. `None` when no frame has visible text.
pub fn visible_text(line: &str) -> Option<String> {
    line.split('\r')
        .map(strip_ansi)
        .rfind(|frame| !frame.trim().is_empty())
}

/// Classifies one line of child output by its [`visible_text`]. Returns
/// `None` for every line that is not a recognised form.
pub fn parse_line(line: &str) -> Option<Parsed> {
    let line = visible_text(line)?;
    parse_libtest(&line)
        .or_else(|| parse_go_package(&line))
        .or_else(|| parse_script_started(&line))
        .or_else(|| parse_compiling(&line))
}

/// Parses libtest's `test <name> ... ok|FAILED|ignored[, <reason>]`. The
/// name ends at the first ` ... ` followed by a known result, so both a name
/// and an ignore reason may contain the separator. A test whose own output
/// lands on the same line leaves no known result and is ignored.
fn parse_libtest(line: &str) -> Option<Parsed> {
    let rest = line.strip_prefix("test ")?;
    rest.match_indices(" ... ").find_map(|(at, sep)| {
        let outcome = match &rest[at + sep.len()..] {
            "ok" => Outcome::Passed,
            "FAILED" => Outcome::Failed,
            r if r == "ignored" || r.starts_with("ignored, ") => Outcome::Ignored,
            _ => return None,
        };
        test_result(&rest[..at], outcome)
    })
}

/// Parses `go test`'s package summary, `ok  \t<pkg>\t<duration>|(cached)...`
/// or `FAIL\t<pkg>\t<duration>`, also `FAIL\t<pkg> [build failed]` and
/// `[setup failed]` (space-separated). The summary field, with Go's exact
/// separator, is required so that a test's own
/// diagnostic starting with `FAIL\t` is not taken for a package. Packages
/// without tests (`?   \t<pkg>\t[no test files]`), per-test `--- FAIL` lines
/// and the bare trailing `FAIL` are not package results.
fn parse_go_package(line: &str) -> Option<Parsed> {
    let (rest, outcome) = if let Some(rest) = line.strip_prefix("ok  \t") {
        (rest, Outcome::Passed)
    } else {
        (line.strip_prefix("FAIL\t")?, Outcome::Failed)
    };
    let package = if let Some((package, summary)) = rest.split_once('\t') {
        // `<pkg>\t<duration>` or `<pkg>\t(cached)`, possibly followed by
        // more tab-separated fields such as coverage.
        let field = summary.split('\t').next().unwrap_or_default();
        let is_duration = field
            .strip_suffix('s')
            .is_some_and(|secs| secs.parse::<f64>().is_ok());
        (is_duration || field == "(cached)").then_some(package)?
    } else {
        // `<pkg> [build failed]` or `<pkg> [setup failed]`.
        rest.strip_suffix(" [build failed]")
            .or_else(|| rest.strip_suffix(" [setup failed]"))?
    };
    test_result(package, outcome)
}

/// Builds a `Parsed::Test`, rejecting a blank name.
fn test_result(name: &str, outcome: Outcome) -> Option<Parsed> {
    if name.trim().is_empty() {
        return None;
    }
    Some(Parsed::Test {
        name: name.to_string(),
        outcome,
    })
}

/// Parses the visa-service script runner's `==== TRY <script> ====` marker.
fn parse_script_started(line: &str) -> Option<Parsed> {
    let script = line
        .strip_prefix("==== TRY ")?
        .strip_suffix(" ====")?
        .trim();
    (!script.is_empty()).then(|| Parsed::ScriptStarted(script.to_string()))
}

/// Parses cargo's `   Compiling <crate> v<version> [(<path>)]`, requiring a
/// `v` and a digit to start the version so that other lines starting with
/// `Compiling` are not counted.
fn parse_compiling(line: &str) -> Option<Parsed> {
    let mut words = line
        .trim_start()
        .strip_prefix("Compiling ")?
        .split_whitespace();
    let krate = words.next()?;
    words
        .next()?
        .strip_prefix('v')?
        .starts_with(|c: char| c.is_ascii_digit())
        .then(|| Parsed::Compiling(krate.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Shorthand for the expected value of a test-result line.
    fn test(name: &str, outcome: Outcome) -> Option<Parsed> {
        Some(Parsed::Test {
            name: name.to_string(),
            outcome,
        })
    }

    /// A passing libtest line yields the test name and `Passed`.
    #[test]
    fn libtest_ok() {
        assert_eq!(
            parse_line("test cli_definition_is_valid ... ok"),
            test("cli_definition_is_valid", Outcome::Passed)
        );
    }

    /// A failing libtest line yields `Failed`; a module path stays in the name.
    #[test]
    fn libtest_failed() {
        assert_eq!(
            parse_line("test build::tests::it_works ... FAILED"),
            test("build::tests::it_works", Outcome::Failed)
        );
    }

    /// An ignored test is `Ignored` whether or not libtest prints a reason.
    #[test]
    fn libtest_ignored_with_and_without_reason() {
        assert_eq!(
            parse_line("test slow_one ... ignored"),
            test("slow_one", Outcome::Ignored)
        );
        assert_eq!(
            parse_line("test needs_root ... ignored, requires root"),
            test("needs_root", Outcome::Ignored)
        );
        assert_eq!(
            parse_line("test slow ... ignored, waits ... then ok"),
            test("slow", Outcome::Ignored)
        );
    }

    /// The name is everything up to the *last* ` ... `, so a doctest name
    /// containing the separator survives intact.
    #[test]
    fn libtest_name_up_to_last_separator() {
        assert_eq!(
            parse_line("test src/lib.rs - f (line 3) ... x ... ok"),
            test("src/lib.rs - f (line 3) ... x", Outcome::Passed)
        );
    }

    /// Go's per-package summary lines carry the package result, with or
    /// without a timing or `(cached)` suffix.
    #[test]
    fn go_package_ok_and_fail() {
        assert_eq!(
            parse_line("ok  \tzpr.org/vsapi/client\t0.409s"),
            test("zpr.org/vsapi/client", Outcome::Passed)
        );
        assert_eq!(
            parse_line("ok  \tzpr.org/vsapi/client\t(cached)"),
            test("zpr.org/vsapi/client", Outcome::Passed)
        );
        assert_eq!(
            parse_line("FAIL\tzpr.org/vsapi/server\t1.002s"),
            test("zpr.org/vsapi/server", Outcome::Failed)
        );
        assert_eq!(
            parse_line("FAIL\tzpr.org/vsapi/server [build failed]"),
            test("zpr.org/vsapi/server", Outcome::Failed)
        );
    }

    /// A test's own diagnostic that happens to start like a package line is
    /// not a package result: the summary needs a duration, `(cached)` or a
    /// `[... failed]` marker.
    #[test]
    fn go_diagnostic_is_none() {
        assert_eq!(parse_line("FAIL\tconnection refused"), None);
        assert_eq!(parse_line("ok  \tdone"), None);
        assert_eq!(parse_line("FAIL\tworker 2s remaining"), None);
        assert_eq!(parse_line("FAIL\tworker\t[build failed]"), None);
    }

    /// Only the last frame of a line holding `\r` progress redraws counts,
    /// as on a terminal.
    #[test]
    fn last_redraw_frame_is_parsed() {
        assert_eq!(
            parse_line("    Building [==> ] 3/90\r   Compiling libeval v0.22.1\r"),
            Some(Parsed::Compiling("libeval".to_string()))
        );
    }

    /// A package without tests reports nothing.
    #[test]
    fn go_no_test_files_is_none() {
        assert_eq!(parse_line("?   \tzpr.org/vsapi/cmd\t[no test files]"), None);
    }

    /// Go's per-test failure lines and its bare trailing `FAIL` are not
    /// results: the package line carries the result.
    #[test]
    fn go_dash_fail_line_is_none() {
        assert_eq!(parse_line("--- FAIL: TestDial (0.00s)"), None);
        assert_eq!(parse_line("    --- FAIL: TestDial/sub (0.00s)"), None);
        assert_eq!(parse_line("FAIL"), None);
    }

    /// The visa-service script runner's start marker names the script.
    #[test]
    fn visa_try_marker() {
        assert_eq!(
            parse_line("==== TRY zpt-test.sh ===="),
            Some(Parsed::ScriptStarted("zpt-test.sh".to_string()))
        );
        assert_eq!(parse_line("==== TRY  ===="), None);
    }

    /// Cargo's `Compiling` line yields the crate name, coloured or not.
    #[test]
    fn cargo_compiling_with_ansi_colour() {
        let expected = Some(Parsed::Compiling("libeval".to_string()));
        assert_eq!(
            parse_line("   Compiling libeval v0.22.1 (/src/libeval)"),
            expected
        );
        assert_eq!(
            parse_line("\x1b[1m\x1b[32m   Compiling\x1b[0m libeval v0.22.1"),
            expected
        );
        assert_eq!(parse_line("   Compiling the world"), None);
        assert_eq!(parse_line("Compiling the vendored deps"), None);
    }

    /// Everything else, including a test line broken by interleaved output,
    /// is ignored.
    #[test]
    fn noise_is_none() {
        for line in [
            "",
            "running 3 tests",
            "test result: ok. 12 passed; 0 failed",
            "test foo ... #0 thread 'x' panicked",
            "warning: unused",
            "test  ... ok",
            "\u{fffd}\u{fffd} garbage \x07",
        ] {
            assert_eq!(parse_line(line), None, "{line:?}");
        }
    }

    /// Escape sequences and control characters other than tab are removed.
    #[test]
    fn strip_ansi_removes_escapes_and_controls() {
        assert_eq!(strip_ansi("\x1b[32m INFO\x1b[0m a\rb"), " INFO ab");
        assert_eq!(strip_ansi("a\tb\x1b]0;title\x07c"), "a\tbc");
        assert_eq!(strip_ansi("trailing \x1b["), "trailing ");
        // `tput sgr0` on xterm: a two-part reset, `ESC ( B` then CSI.
        assert_eq!(strip_ansi("\x1b(B\x1b[mok"), "ok");
    }
}
