//! Text that came from a provider or a browser, made safe to print or log.

/// Longer than any sentence a provider means for a person.
const MAX_PROSE: usize = 200;

/// A sentence or a name from a provider, for a terminal or a log line: no
/// control character (an escape sequence starts with one), none that changes
/// the direction of the text around it, and not too long.
pub(crate) fn prose(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control() && !reorders(*c))
        .take(MAX_PROSE)
        .collect()
}

/// Bidirectional marks, embeddings, overrides and isolates, and the invisible
/// characters around them, the line and paragraph separators included.
fn reorders(c: char) -> bool {
    matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

/// An OAuth error code as it is, or a fixed text for anything that isn't made
/// like one, small letters and underscores: a token is not, so none is printed
/// for an error. Never mended: what is decided by a code (`invalid_grant`
/// deletes a login) must not be decided by something close to it.
pub(crate) fn error_code(raw: &str) -> String {
    let plain = |b: u8| b.is_ascii_lowercase() || b == b'_';
    if !raw.is_empty() && raw.len() <= 64 && raw.bytes().all(plain) {
        raw.to_string()
    } else {
        "an unreadable error".into()
    }
}

/// Whether a request can carry it as it is: printable ASCII, no space.
pub(crate) fn is_token_text(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_graphic())
}

/// A serde_json error without its message: an invalid-type message quotes
/// the value it found, and that value can be a token.
pub(crate) fn json_error(err: &serde_json::Error) -> String {
    use serde_json::error::Category;
    let kind = match err.classify() {
        Category::Io => "unreadable",
        Category::Syntax => "not JSON",
        Category::Data => "unexpected shape",
        Category::Eof => "truncated",
    };
    format!("{kind} at line {} column {}", err.line(), err.column())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prose_cannot_drive_a_terminal() {
        assert_eq!(prose("No thanks, Zoë"), "No thanks, Zoë");
        assert_eq!(prose("a\u{1b}[31mb\r\nc\u{9b}d"), "a[31mbcd");
        assert_eq!(prose("ab\u{202e}cd\u{2066}e\u{200b}"), "abcde");
        assert_eq!(prose(&"x".repeat(500)).len(), MAX_PROSE);
    }

    #[test]
    fn an_error_code_is_never_mended_into_another() {
        assert_eq!(error_code("invalid_grant"), "invalid_grant");
        for odd in [
            "rt-canary-1",
            "Invalid_grant",
            "invalid_\ngrant",
            "invalid_grant ",
            "",
            &"x".repeat(65),
        ] {
            assert_eq!(error_code(odd), "an unreadable error");
        }
    }

    #[test]
    fn json_errors_never_quote_the_input() {
        let err = serde_json::from_str::<Vec<String>>(r#""rt-secret-value""#).unwrap_err();
        assert!(err.to_string().contains("rt-secret-value"), "serde does");
        let text = json_error(&err);
        assert!(text.starts_with("unexpected shape at line 1"), "{text}");
    }
}
