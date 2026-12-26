//! The small HTML pages the loopback listener answers the browser with.

/// What the browser tab shows after the redirect. Only the app's name is the
/// consumer's; the rest is fixed, and escaped where it carries text from a
/// request. No page says that the person is signed in: the exchange and the
/// question whose account it is are still to come.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pages {
    app_name: String,
}

pub(crate) struct Page {
    pub status: u16,
    pub reason: &'static str,
    pub body: String,
}

impl Pages {
    pub fn new(app_name: impl Into<String>) -> Self {
        Self {
            app_name: app_name.into(),
        }
    }

    pub fn app_name(&self) -> &str {
        &self.app_name
    }

    pub(crate) fn received(&self) -> Page {
        let app = escape(&self.app_name);
        Page {
            status: 200,
            reason: "OK",
            body: render(
                &format!("Go back to {app}"),
                Tone::Done,
                &format!("Go back to {app}"),
                "The sign-in is finished there. You can close this tab.",
                None,
            ),
        }
    }

    pub(crate) fn failed(&self, error: &str, description: Option<&str>) -> Page {
        let app = escape(&self.app_name);
        let detail = match description {
            Some(text) if !text.is_empty() => format!("{} ({})", escape(text), escape(error)),
            _ => escape(error),
        };
        Page {
            status: 200,
            reason: "OK",
            body: render(
                &format!("{app}: sign-in didn't finish"),
                Tone::Problem,
                "Sign-in didn't finish",
                &format!("You can close this tab and try again from {app}."),
                Some(&detail),
            ),
        }
    }

    pub(crate) fn not_this_sign_in(&self) -> Page {
        let app = escape(&self.app_name);
        Page {
            status: 400,
            reason: "Bad Request",
            body: render(
                &format!("{app}: not this sign-in"),
                Tone::Problem,
                "This link isn't for the sign-in in progress",
                &format!(
                    "It may be from an earlier attempt. You can close this tab; {app} is still \
                     waiting for the sign-in it started."
                ),
                None,
            ),
        }
    }

    pub(crate) fn not_found(&self) -> Page {
        Page {
            status: 404,
            reason: "Not Found",
            body: render(
                "Not found",
                Tone::Problem,
                "Nothing here",
                "You can close this tab.",
                None,
            ),
        }
    }
}

#[derive(Clone, Copy)]
enum Tone {
    Done,
    Problem,
}

fn render(title: &str, tone: Tone, heading: &str, message: &str, detail: Option<&str>) -> String {
    let (mark, accent) = match tone {
        Tone::Done => ("&#10003;", "#1c6b4b"),
        Tone::Problem => ("!", "#b4532a"),
    };
    let detail = detail
        .map(|d| format!("<p class=\"detail\">{d}</p>"))
        .unwrap_or_default();
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
:root {{ color-scheme: light dark; --paper: #fbf8f1; --ink: #1d1b16; --muted: #6b665c; --card: #ffffff; --line: #e6e0d4; --accent: {accent}; }}
@media (prefers-color-scheme: dark) {{ :root {{ --paper: #171613; --ink: #f1ede4; --muted: #a8a294; --card: #211f1b; --line: #34312b; }} }}
* {{ box-sizing: border-box; }}
body {{ margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 16px; background: var(--paper); color: var(--ink); font: 16px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Ubuntu, Cantarell, sans-serif; }}
main {{ max-width: 420px; width: 100%; background: var(--card); border: 1px solid var(--line); border-radius: 14px; padding: 32px 28px; text-align: center; }}
.mark {{ width: 52px; height: 52px; margin: 0 auto 16px; border-radius: 50%; display: grid; place-items: center; background: var(--accent); color: #fff; font-size: 26px; font-weight: 700; }}
h1 {{ font-size: 21px; margin: 0 0 8px; }}
p {{ margin: 0; color: var(--muted); }}
.detail {{ margin-top: 14px; font: 13px/1.4 ui-monospace, SFMono-Regular, Menlo, monospace; overflow-wrap: anywhere; }}
</style>
</head>
<body>
<main>
<div class="mark" aria-hidden="true">{mark}</div>
<h1>{heading}</h1>
<p>{message}</p>
{detail}
</main>
</body>
</html>
"#
    )
}

/// Escape text for HTML element content and attribute values.
pub(crate) fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pages_say_the_tab_can_be_closed_and_name_the_app() {
        let pages = Pages::new("Example Desktop");
        for page in [
            pages.received(),
            pages.failed("access_denied", None),
            pages.not_this_sign_in(),
        ] {
            assert!(page.body.contains("close this tab"));
            assert!(page.body.contains("Example Desktop"));
            assert!(page.body.starts_with("<!doctype html>"));
        }
        assert_eq!(pages.not_found().status, 404);
        assert_eq!(pages.not_this_sign_in().status, 400);
    }

    #[test]
    fn request_text_is_escaped() {
        let pages = Pages::new("A <b>&</b> app");
        let page = pages.failed("<script>", Some("\"x\" & 'y'"));
        assert!(!page.body.contains("<script>"));
        assert!(!page.body.contains("<b>"));
        assert!(page.body.contains("&lt;script&gt;"));
        assert!(page.body.contains("&quot;x&quot; &amp; &#39;y&#39;"));
    }
}
