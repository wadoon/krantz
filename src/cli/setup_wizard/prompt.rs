//! The prompt layer: one trait, a terminal implementation, and a scripted
//! implementation for tests (design §4).
//!
//! Shared parsing lives in free functions so the terminal and scripted
//! prompters cannot disagree about defaults, confirmations, or selection
//! bounds.

use std::io::Write;

use anyhow::{Context, Result, bail};

/// Interactive input for the setup wizard. Every method writes its prompt to
/// stdout (terminal) or pops a recorded answer (tests).
pub trait Prompter {
    /// A non-empty answer; an empty line takes `default`, and without a
    /// default it is an error.
    fn ask(&mut self, label: &str, default: Option<&str>) -> Result<String>;
    /// A trimmed answer, or `None` for an empty line.
    fn ask_optional(&mut self, label: &str) -> Result<Option<String>>;
    /// `y`/`yes`/`n`/`no` (case-insensitive); an empty line takes `default`.
    fn confirm(&mut self, label: &str, default: bool) -> Result<bool>;
    /// One zero-based choice from `options`; an empty list is an error.
    fn select(&mut self, label: &str, options: &[String]) -> Result<usize>;
    /// A body of several lines, terminated by a line containing only `.`.
    fn multiline(&mut self, label: &str) -> Result<String>;
}

/// The real prompter: stdin lines, prompts on stdout.
pub struct TerminalPrompter;

impl Prompter for TerminalPrompter {
    fn ask(&mut self, label: &str, default: Option<&str>) -> Result<String> {
        let prompt = match default {
            Some(default) => format!("{label} [{default}]: "),
            None => format!("{label}: "),
        };
        let answer = read_answer(&prompt)?;
        resolve_ask(label, &answer, default)
    }

    fn ask_optional(&mut self, label: &str) -> Result<Option<String>> {
        let answer = read_answer(&format!("{label} (optional): "))?;
        Ok(resolve_optional(&answer))
    }

    fn confirm(&mut self, label: &str, default: bool) -> Result<bool> {
        let hint = if default { "[Y/n]" } else { "[y/N]" };
        let answer = read_answer(&format!("{label} {hint}: "))?;
        resolve_confirm(label, &answer, default)
    }

    fn select(&mut self, label: &str, options: &[String]) -> Result<usize> {
        if options.is_empty() {
            bail!("{label}: there are no options to select");
        }
        println!("{label}:");
        for (index, option) in options.iter().enumerate() {
            println!("  {}) {option}", index + 1);
        }
        let answer = read_answer(&format!("Choice [1-{}]: ", options.len()))?;
        parse_choice(label, options, &answer)
    }

    fn multiline(&mut self, label: &str) -> Result<String> {
        println!("{label} (finish with a line containing only '.'):");
        let mut lines = Vec::new();
        loop {
            let line = read_answer("")?;
            let line = line.trim_end_matches(['\r', '\n']);
            if line == "." {
                break;
            }
            lines.push(line.to_string());
        }
        Ok(lines.join("\n"))
    }
}

/// Print a prompt, flush it, and read one line. EOF is an error: the wizard
/// cannot continue without input.
fn read_answer(prompt: &str) -> Result<String> {
    print!("{prompt}");
    std::io::stdout().flush().context("flushing stdout")?;
    let mut line = String::new();
    let read = std::io::stdin()
        .read_line(&mut line)
        .context("reading an answer from stdin")?;
    if read == 0 {
        bail!("standard input closed before an answer was given");
    }
    Ok(line)
}

/// A line answer: trimmed, with an empty line taking the default (and an
/// error when there is no default).
fn resolve_ask(label: &str, answer: &str, default: Option<&str>) -> Result<String> {
    let answer = answer.trim();
    if answer.is_empty() {
        return match default {
            Some(default) => Ok(default.to_string()),
            None => bail!("{label}: an answer is required"),
        };
    }
    Ok(answer.to_string())
}

/// An optional line answer: empty means "skip".
fn resolve_optional(answer: &str) -> Option<String> {
    let answer = answer.trim();
    (!answer.is_empty()).then(|| answer.to_string())
}

/// `y`/`yes`/`n`/`no`, case-insensitively; an empty line takes `default`.
fn resolve_confirm(label: &str, answer: &str, default: bool) -> Result<bool> {
    match answer.trim().to_ascii_lowercase().as_str() {
        "" => Ok(default),
        "y" | "yes" => Ok(true),
        "n" | "no" => Ok(false),
        other => bail!("{label}: expected y or n, got {other:?}"),
    }
}

/// The single selection rule: a non-empty list and an in-range zero-based
/// index. The error names the 1-based choice a human would have typed.
fn resolve_select(label: &str, index: usize, options: &[String]) -> Result<usize> {
    if options.is_empty() {
        bail!("{label}: there are no options to select");
    }
    if index >= options.len() {
        bail!(
            "{label}: choice {} is outside the 1..={} available option(s)",
            index.saturating_add(1),
            options.len()
        );
    }
    Ok(index)
}

/// Parse a 1-based choice typed at the terminal and return the zero-based
/// index. Pure so the error message is unit-tested without a TTY.
fn parse_choice(label: &str, options: &[String], answer: &str) -> Result<usize> {
    let count = options.len();
    if count == 0 {
        bail!("{label}: there are no options to select");
    }
    let choice: usize = answer
        .trim()
        .parse()
        .with_context(|| format!("{label}: expected a number between 1 and {count}"))?;
    if choice == 0 {
        bail!("{label}: choice 0 is outside the 1..={count} available option(s)");
    }
    resolve_select(label, choice - 1, options)
}

/// One recorded answer. `select` uses a ready-made zero-based index so a test
/// can script an out-of-range choice.
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// A line answer for `ask`, `ask_optional`, `confirm`, or `multiline`.
    Text(String),
    /// A zero-based choice for `select`.
    Index(usize),
    /// A complete body for `multiline` (preserved verbatim).
    Multiline(String),
}

/// A prompter that replays recorded answers, so the whole wizard runs
/// without a TTY.
#[cfg(test)]
#[derive(Default)]
pub struct ScriptedPrompter {
    answers: std::collections::VecDeque<Answer>,
}

#[cfg(test)]
impl ScriptedPrompter {
    pub fn new(answers: impl IntoIterator<Item = Answer>) -> Self {
        Self {
            answers: answers.into_iter().collect(),
        }
    }

    /// Pop the next recorded answer, naming the prompt when the script runs
    /// out or the answer has the wrong kind.
    fn next(&mut self, label: &str, expected: &str) -> Result<Answer> {
        self.answers
            .pop_front()
            .with_context(|| format!("scripted prompter ran out of answers at {label:?}"))
            .and_then(|answer| match answer {
                Answer::Text(text) if expected == "text" => Ok(Answer::Text(text)),
                Answer::Index(index) if expected == "index" => Ok(Answer::Index(index)),
                Answer::Multiline(text) if expected == "multiline" => Ok(Answer::Multiline(text)),
                Answer::Text(text) if expected == "multiline" => Ok(Answer::Multiline(text)),
                other => bail!(
                    "scripted prompter expected a {expected} answer for {label:?}, got {other:?}"
                ),
            })
    }
}

#[cfg(test)]
impl Prompter for ScriptedPrompter {
    fn ask(&mut self, label: &str, default: Option<&str>) -> Result<String> {
        let Answer::Text(text) = self.next(label, "text")? else {
            unreachable!("`next` filters the answer kind")
        };
        resolve_ask(label, &text, default)
    }

    fn ask_optional(&mut self, label: &str) -> Result<Option<String>> {
        let Answer::Text(text) = self.next(label, "text")? else {
            unreachable!("`next` filters the answer kind")
        };
        Ok(resolve_optional(&text))
    }

    fn confirm(&mut self, label: &str, default: bool) -> Result<bool> {
        let Answer::Text(text) = self.next(label, "text")? else {
            unreachable!("`next` filters the answer kind")
        };
        resolve_confirm(label, &text, default)
    }

    fn select(&mut self, label: &str, options: &[String]) -> Result<usize> {
        let Answer::Index(index) = self.next(label, "index")? else {
            unreachable!("`next` filters the answer kind")
        };
        resolve_select(label, index, options)
    }

    fn multiline(&mut self, label: &str) -> Result<String> {
        let Answer::Multiline(text) = self.next(label, "multiline")? else {
            unreachable!("`next` filters the answer kind")
        };
        Ok(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scripted_prompter_replays_a_full_conversation() {
        let mut prompter = ScriptedPrompter::new([
            Answer::Text("imap.example.org".into()),
            Answer::Text(String::new()),
            Answer::Text("yes".into()),
            Answer::Index(1),
            Answer::Multiline("first line\nsecond line".into()),
        ]);

        assert_eq!(
            prompter.ask("Host", Some("localhost")).unwrap(),
            "imap.example.org"
        );
        assert_eq!(prompter.ask_optional("Proxy").unwrap(), None);
        assert!(prompter.confirm("Dry run?", false).unwrap());
        assert_eq!(
            prompter
                .select("TLS", &["implicit".into(), "starttls".into()])
                .unwrap(),
            1
        );
        assert_eq!(
            prompter.multiline("Notes").unwrap(),
            "first line\nsecond line"
        );
    }

    #[test]
    fn empty_ask_takes_the_default() {
        let mut prompter = ScriptedPrompter::new([Answer::Text(String::new())]);
        assert_eq!(
            prompter.ask("Host", Some("localhost")).unwrap(),
            "localhost"
        );
    }

    #[test]
    fn empty_ask_without_a_default_is_an_error() {
        let mut prompter = ScriptedPrompter::new([Answer::Text("   ".into())]);
        let err = prompter.ask("Host", None).unwrap_err();
        assert!(
            format!("{err:#}").contains("Host"),
            "the error names the label: {err:#}"
        );
    }

    #[test]
    fn select_rejects_an_index_outside_the_options() {
        let options = ["implicit".to_string(), "starttls".to_string()];
        let mut prompter = ScriptedPrompter::new([Answer::Index(2)]);
        let err = prompter.select("TLS", &options).unwrap_err();
        let message = format!("{err:#}");
        assert!(
            message.contains("choice 3") && message.contains("1..=2"),
            "the error names the 1-based choice: {message}"
        );
    }

    #[test]
    fn select_error_names_the_one_based_choice_typed() {
        let options = ["implicit".to_string(), "starttls".to_string()];
        let err = parse_choice("TLS", &options, "3").unwrap_err();
        let message = format!("{err:#}");
        assert!(
            message.contains("choice 3"),
            "typing 3 must be reported as choice 3: {message}"
        );
        assert!(
            message.contains("1..=2"),
            "the error states the valid range: {message}"
        );

        assert_eq!(
            parse_choice("TLS", &options, " 2 ").unwrap(),
            1,
            "a valid 1-based choice maps to the zero-based index"
        );
        assert!(parse_choice("TLS", &options, "0").is_err());
        assert!(parse_choice("TLS", &options, "two").is_err());
        assert!(parse_choice("TLS", &[], "1").is_err());
    }

    #[test]
    fn select_rejects_an_empty_option_list() {
        let mut prompter = ScriptedPrompter::new([Answer::Index(0)]);
        assert!(prompter.select("TLS", &[]).is_err());
    }

    #[test]
    fn confirm_accepts_y_yes_n_no_and_empty() {
        for (answer, default, expected) in [
            ("y", false, true),
            ("YES", false, true),
            ("n", true, false),
            ("No", true, false),
            ("", true, true),
            ("", false, false),
        ] {
            let mut prompter = ScriptedPrompter::new([Answer::Text(answer.into())]);
            assert_eq!(
                prompter.confirm("Continue?", default).unwrap(),
                expected,
                "answer {answer:?} with default {default}"
            );
        }
    }

    #[test]
    fn confirm_rejects_garbage() {
        let mut prompter = ScriptedPrompter::new([Answer::Text("maybe".into())]);
        assert!(prompter.confirm("Continue?", true).is_err());
    }

    #[test]
    fn ask_optional_keeps_a_non_empty_answer() {
        let mut prompter = ScriptedPrompter::new([Answer::Text(" mail/work ".into())]);
        assert_eq!(
            prompter.ask_optional("pass entry").unwrap(),
            Some("mail/work".to_string())
        );
    }

    #[test]
    fn a_script_that_runs_out_names_the_prompt() {
        let mut prompter = ScriptedPrompter::default();
        let err = prompter.ask("Host", None).unwrap_err();
        assert!(format!("{err:#}").contains("Host"), "{err:#}");
    }
}
