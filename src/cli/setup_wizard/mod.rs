//! `krantz setup`: the interactive setup wizard (design §3).

mod draft;
mod prompt;
mod secrets;

pub use prompt::{Prompter, TerminalPrompter};
// Consumed by the IMAP, calendar, and LLM steps in the later tasks; until then
// the wizard flow does not reference these items.
#[allow(unused_imports)]
pub use secrets::{
    SecretBackend, SecretChoice, ask_backend, resolve_choice, store_with_terminal, verify_choice,
};

use std::io::IsTerminal;

use anyhow::{Result, bail};

use crate::paths::Paths;

/// Run the interactive wizard. Task 1 only establishes the TTY guard; the
/// flow is added by later tasks and nothing is written here.
pub fn setup(paths: &Paths, force: bool) -> Result<()> {
    require_tty(std::io::stdin().is_terminal() && std::io::stdout().is_terminal())?;
    let _ = (paths, force);
    bail!("the setup wizard flow is not implemented yet")
}

/// Refuse a non-interactive invocation and name the non-interactive
/// alternative. Pure so a unit test needs no real terminal.
fn require_tty(interactive: bool) -> Result<()> {
    if !interactive {
        bail!(
            "`krantz setup` needs an interactive terminal; \
             use `krantz init` to write starter files non-interactively"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_without_a_tty_errors_and_names_krantz_init() {
        let err = require_tty(false).unwrap_err();
        let message = format!("{err:#}");
        assert!(
            message.contains("krantz init"),
            "the refusal must point at the non-interactive alternative: {message}"
        );
    }

    #[test]
    fn setup_with_a_tty_passes_the_guard() {
        require_tty(true).unwrap();
    }
}
