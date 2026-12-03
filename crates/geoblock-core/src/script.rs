//! Contract: `NftScript`, the only value an nft write accepts, and the validator that proves a
//! script addresses nothing but the owned table `inet geoblock`.
//! Inputs: script text produced by the renderer. Outputs: `NftScript` or
//! `CoreError::ForeignTableInScript` naming the offending command.
//! Invariants: every top-level command of an `NftScript` is one of
//! `add table inet geoblock`, `delete table inet geoblock`,
//! `table inet geoblock { ... }` (at most one block per script),
//! `flush chain inet geoblock <name>`, `add rule inet geoblock <name> ...`;
//! commands are split at newlines and `;` outside braces, quotes and comments; no statement at
//! any depth starts with `include`, `define`, `redefine`, `undefine` or another command
//! keyword; backslashes outside quotes are refused (no line continuation games).
//! `NftScript::new` is the only constructor (no `From<String>`, no `Deserialize`).
//! Must not: execute nft, or accept `flush ruleset` or any other table or family.

use crate::error::CoreError;

/// Address family of the owned table.
pub const OWNED_TABLE_FAMILY: &str = "inet";
/// Name of the owned table.
pub const OWNED_TABLE_NAME: &str = "geoblock";
/// Version of the table layout written into the input chain marker.
pub const LAYOUT_VERSION: u32 = 1;

/// Which transaction a script performs (PLAN 2.4).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum ScriptKind {
    Full,
    Policy,
    Rescue,
    Delete,
}

impl ScriptKind {
    /// `full`, `policy`, `rescue` or `delete`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Policy => "policy",
            Self::Rescue => "rescue",
            Self::Delete => "delete",
        }
    }
}

/// A validated nft script that touches only `inet geoblock`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NftScript {
    text: String,
    kind: ScriptKind,
}

impl NftScript {
    /// The only constructor: validates `text` with `validate_owned_only`.
    pub(crate) fn new(kind: ScriptKind, text: String) -> Result<NftScript, CoreError> {
        validate_owned_only(&text)?;
        Ok(NftScript { text, kind })
    }

    /// The script text, ready for `nft -f -`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    #[must_use]
    pub fn kind(&self) -> ScriptKind {
        self.kind
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Token<'a> {
    Word(&'a str),
    Quoted(&'a str),
    Open,
    Close,
    /// Newline or `;`.
    End,
}

fn render(tokens: &[Token<'_>]) -> String {
    let parts: Vec<String> = tokens
        .iter()
        .map(|t| match t {
            Token::Word(w) => (*w).to_owned(),
            Token::Quoted(q) => format!("\"{q}\""),
            Token::Open => "{".to_owned(),
            Token::Close => "}".to_owned(),
            Token::End => ";".to_owned(),
        })
        .collect();
    parts.join(" ")
}

fn tokenize(text: &str) -> Result<Vec<Token<'_>>, CoreError> {
    let bytes = text.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' | b'\r' => i += 1,
            b'\n' | b';' => {
                tokens.push(Token::End);
                i += 1;
            }
            b'{' => {
                tokens.push(Token::Open);
                i += 1;
            }
            b'}' => {
                tokens.push(Token::Close);
                i += 1;
            }
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'"' => {
                let start = i + 1;
                let len = bytes[start..]
                    .iter()
                    .position(|&b| b == b'"')
                    .ok_or_else(|| {
                        CoreError::ForeignTableInScript(format!(
                            "unterminated string: {}",
                            &text[i..]
                        ))
                    })?;
                tokens.push(Token::Quoted(&text[start..start + len]));
                i = start + len + 1;
            }
            b'\\' => {
                return Err(CoreError::ForeignTableInScript(
                    "backslash outside a quoted string".to_owned(),
                ));
            }
            _ => {
                let start = i;
                while i < bytes.len()
                    && !matches!(
                        bytes[i],
                        b' ' | b'\t' | b'\r' | b'\n' | b';' | b'{' | b'}' | b'#' | b'"' | b'\\'
                    )
                {
                    i += 1;
                }
                tokens.push(Token::Word(&text[start..i]));
            }
        }
    }
    Ok(tokens)
}

/// Keywords that may not start a statement anywhere in a script (commands and preprocessor
/// directives; inside a table block nft would treat several of them as directives).
const FORBIDDEN_STATEMENT_STARTS: [&str; 18] = [
    "include", "define", "redefine", "undefine", "table", "flush", "delete", "insert", "replace",
    "create", "destroy", "reset", "list", "rename", "monitor", "export", "import", "describe",
];

fn is_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// True when a block whose `{` precedes `body` stays open through all of `body`.
fn closes_only_at_end(body: &[Token<'_>]) -> bool {
    let mut depth = 1_usize;
    for token in body {
        match token {
            Token::Open => depth += 1,
            Token::Close => match depth.checked_sub(1) {
                Some(0) | None => return false,
                Some(next) => depth = next,
            },
            _ => {}
        }
    }
    true
}

/// Check nested statements (`tokens` excludes the command head) for forbidden starts.
/// `at_start` says whether the first token begins a statement.
fn check_nested(
    tokens: &[Token<'_>],
    mut at_start: bool,
    command: &[Token<'_>],
) -> Result<(), CoreError> {
    for token in tokens {
        match token {
            Token::Open | Token::Close | Token::End => at_start = true,
            Token::Word(word) => {
                if at_start && FORBIDDEN_STATEMENT_STARTS.contains(word) {
                    return Err(CoreError::ForeignTableInScript(render(command)));
                }
                at_start = false;
            }
            Token::Quoted(_) => at_start = false,
        }
    }
    Ok(())
}

/// Accept a script only when every top-level command addresses `inet geoblock` in one of
/// the allowed shapes (see the module contract).
fn validate_owned_only(text: &str) -> Result<(), CoreError> {
    let tokens = tokenize(text)?;
    let mut table_blocks = 0_u32;
    let mut start = 0;
    let mut depth = 0_usize;
    let mut commands: Vec<&[Token<'_>]> = Vec::new();
    for (index, token) in tokens.iter().enumerate() {
        match token {
            Token::Open => depth += 1,
            Token::Close => {
                depth = depth.checked_sub(1).ok_or_else(|| {
                    CoreError::ForeignTableInScript(format!(
                        "unbalanced braces: {}",
                        render(&tokens[start..=index])
                    ))
                })?;
            }
            Token::End if depth == 0 => {
                commands.push(&tokens[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(CoreError::ForeignTableInScript(format!(
            "unbalanced braces: {}",
            render(&tokens[start..])
        )));
    }
    commands.push(&tokens[start..]);

    use Token::{Close, Open, Word};
    let family = OWNED_TABLE_FAMILY;
    let table = OWNED_TABLE_NAME;
    for command in commands {
        let foreign = || CoreError::ForeignTableInScript(render(command));
        match command {
            [] => {}
            [Word("add" | "delete"), Word("table"), Word(f), Word(t)]
                if *f == family && *t == table => {}
            [Word("table"), Word(f), Word(t), Open, body @ .., Close]
                if *f == family && *t == table =>
            {
                // The final `}` must close the opening `{`, so the block is one command.
                table_blocks += 1;
                if table_blocks > 1 || !closes_only_at_end(body) {
                    return Err(foreign());
                }
                check_nested(body, true, command)?;
            }
            [Word("flush"), Word("chain"), Word(f), Word(t), Word(name)]
                if *f == family && *t == table && is_identifier(name) => {}
            [
                Word("add"),
                Word("rule"),
                Word(f),
                Word(t),
                Word(name),
                rest @ ..,
            ] if *f == family && *t == table && is_identifier(name) && !rest.is_empty() => {
                check_nested(rest, false, command)?;
            }
            _ => return Err(foreign()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{NftScript, ScriptKind, validate_owned_only};
    use crate::error::CoreError;

    const FULL: &str = r#"add table inet geoblock
delete table inet geoblock
table inet geoblock {
  set acc4 { type ipv4_addr . inet_service; flags dynamic,timeout; timeout 1m; size 65536; }
  map src4 { type ipv4_addr : verdict; flags interval; elements = { 192.0.2.0/24 : goto c4_KR,
    198.51.100.0-198.51.100.9 : goto c4_US } }
  chain c4_KR {
    ip daddr != 224.0.0.0/4 ct state new update @acc4 { ip saddr . th sport limit rate 1/minute burst 1 packets } counter log prefix "GEOBLOCK-ACCEPT-KR: " level info
    counter accept
  }
  chain input {
    type filter hook input priority filter - 5; policy accept;
    ct state established,related accept comment "nft-geoblock:dataset=abc; flush ruleset # not a comment"
    goto dflt6
  }
}
"#;

    const POLICY: &str = "flush chain inet geoblock c4_US\nadd rule inet geoblock c4_US limit rate 30/minute burst 10 packets counter log prefix \"GEOBLOCK-DROP-US: \"\nadd rule inet geoblock c4_US counter drop # trailing comment\n";

    #[test]
    fn accepts_owned_scripts() {
        assert_eq!(validate_owned_only(FULL), Ok(()));
        assert_eq!(validate_owned_only(POLICY), Ok(()));
        assert_eq!(validate_owned_only("delete table inet geoblock\n"), Ok(()));
        assert_eq!(validate_owned_only(""), Ok(()));
        assert_eq!(validate_owned_only("# only a comment\n\n;"), Ok(()));
        let script = NftScript::new(ScriptKind::Policy, POLICY.to_owned());
        assert_eq!(script.as_ref().map(NftScript::kind), Ok(ScriptKind::Policy));
        assert_eq!(script.as_ref().map(NftScript::as_str), Ok(POLICY));
    }

    #[test]
    fn rejects_foreign_commands() {
        let rejected = [
            "flush ruleset",
            "add table ip filter",
            "delete table ip filter",
            "delete table inet geoblock2",
            "delete table ip geoblock",
            "table ip filter { chain INPUT { } }",
            "add rule ip filter INPUT drop",
            "add rule inet other input drop",
            "flush chain ip filter INPUT",
            "flush table inet geoblock",
            "flush chain inet geoblock",
            "add rule inet geoblock input",
            "add chain inet geoblock input",
            "include \"/etc/nftables.conf\"",
            "define X = 1",
            "add rule inet geoblock input counter; flush ruleset",
            "flush chain inet geoblock c4_KR; delete table ip filter",
            "add table inet geoblock; add table inet geoblock2",
            "table inet geoblock { }\ntable inet geoblock { }",
            "table inet geoblock { } table ip filter { }",
            "table inet geoblock { } x { }",
            "table inet geoblock { include \"/tmp/x\" }",
            "table inet geoblock { chain c { define X = 1 } }",
            "table inet geoblock { table ip filter { } }",
            "table inet geoblock {",
            "table inet geoblock { } }",
            "add rule inet geoblock input counter \\\nflush ruleset",
            "add rule inet geoblock input log prefix \"unterminated",
            "add rule inet geoblock in-put drop",
            "list ruleset",
            "table inet geoblock",
        ];
        for script in rejected {
            let result = validate_owned_only(script);
            assert!(
                matches!(result, Err(CoreError::ForeignTableInScript(_))),
                "{script:?} gave {result:?}"
            );
        }
        assert!(NftScript::new(ScriptKind::Full, format!("{FULL}flush ruleset\n")).is_err());
    }
}
