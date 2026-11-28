//! Server capabilities (brief task 12, spec §10).
//!
//! `parse_capabilities` is the pure, testable half: it turns a whitespace
//! separated capability list (as in a `CAPABILITY` response) into the three
//! booleans the pipeline needs. The live session builds the same struct from
//! the `imap` crate's parsed capability set.

/// The capabilities krantz uses to choose wire commands (spec §10).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Capabilities {
    /// RFC 6851 `MOVE`: `move_uid` may use `UID MOVE` directly.
    pub move_: bool,
    /// RFC 4315 `UIDPLUS`: targeted `UID EXPUNGE` is available; without it
    /// `expunge_uid` refuses rather than falling back to a global expunge.
    pub uidplus: bool,
    /// RFC 5032 `IDLE`: cached for the state file; the MVP polls instead.
    pub idle: bool,
}

/// Parse a whitespace-separated capability list (e.g. `IMAP4rev1 MOVE
/// UIDPLUS IDLE`) into the capabilities the pipeline uses.
///
/// Case-insensitive; unknown capabilities are ignored. A response tag or
/// other stray token (e.g. the leading `*` of a `* CAPABILITY` line) is
/// simply unknown and ignored.
pub fn parse_capabilities(s: &str) -> Capabilities {
    let mut caps = Capabilities::default();
    for token in s.split_whitespace() {
        match token.to_ascii_uppercase().as_str() {
            "MOVE" => caps.move_ = true,
            "UIDPLUS" => caps.uidplus = true,
            "IDLE" => caps.idle = true,
            _ => {}
        }
    }
    caps
}

#[cfg(test)]
mod tests {
    use super::{Capabilities, parse_capabilities};

    // --- brief tests ---

    #[test]
    fn caps_are_case_insensitive_and_tokenized() {
        let c = parse_capabilities("IMAP4rev1 MOVE UIDPLUS IDLE");
        assert!(c.move_ && c.uidplus && c.idle);
    }

    #[test]
    fn missing_caps_are_false() {
        let c = parse_capabilities("IMAP4rev1");
        assert!(!c.move_ && !c.uidplus);
    }

    // --- supplementary coverage ---

    #[test]
    fn caps_parse_lowercase_and_mixed_case() {
        let c = parse_capabilities("imap4rev1 move uidPlus idle");
        assert!(c.move_ && c.uidplus && c.idle);
    }

    #[test]
    fn caps_ignore_unknown_tokens() {
        let c = parse_capabilities("IMAP4rev1 AUTH=PLAIN X-OVERRIDE");
        assert!(!c.move_ && !c.uidplus && !c.idle);
    }

    #[test]
    fn caps_default_is_all_false() {
        let c: Capabilities = Capabilities::default();
        assert!(!c.move_ && !c.uidplus && !c.idle);
        assert_eq!(c, parse_capabilities(""));
    }
}
