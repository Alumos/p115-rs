//! Parsing of 115 share links as users paste them (URL, `code-pass`, or a whole share message).

use url::Url;

/// Share identity extracted from user input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareLink {
    pub share_code: String,
    pub receive_code: Option<String>,
}

const SHARE_HOSTS: [&str; 3] = ["115.com", "115cdn.com", "anxia.com"];
const RECEIVE_CODE_LABELS: [&str; 5] = ["访问码", "提取码", "密码", "password=", "pwd="];

/// Extracts `share_code` / `receive_code` from a pasted 115 share link or share message.
///
/// Supported shapes:
/// - `https://115.com/s/{code}?password={pass}` (also `115cdn.com`, `anxia.com`, `share.115.com/{code}`)
/// - `{code}-{pass}` and bare `{code}`
/// - a full share message such as `链接：https://115cdn.com/s/{code} 访问码：{pass}`
#[must_use]
pub fn parse_share_link(input: &str) -> Option<ShareLink> {
    let text = input.trim();
    if text.is_empty() {
        return None;
    }

    if let Some(link) = parse_from_url(text) {
        return Some(link);
    }

    let token = text.trim_matches(|c: char| c == '/' || c == '#' || c.is_whitespace());
    let (code, pass) = match token.split_once('-') {
        Some((code, pass)) => (code, Some(pass)),
        None => (token, None),
    };
    if !is_share_code(code) {
        return None;
    }
    let receive_code = match pass {
        Some(p) if is_receive_code(p) => Some(p.to_owned()),
        Some(_) => return None,
        None => None,
    };
    Some(ShareLink {
        share_code: code.to_ascii_lowercase(),
        receive_code,
    })
}

fn parse_from_url(text: &str) -> Option<ShareLink> {
    let start = text.find("http://").or_else(|| text.find("https://"))?;
    let raw_url: String = text[start..]
        .chars()
        .take_while(|c| c.is_ascii() && !c.is_ascii_whitespace())
        .collect();
    let url = Url::parse(&raw_url).ok()?;
    let host = url.host_str()?.to_ascii_lowercase();
    if !SHARE_HOSTS
        .iter()
        .any(|h| host == *h || host.ends_with(&format!(".{h}")))
    {
        return None;
    }

    let mut segments: Vec<&str> = url.path_segments()?.filter(|s| !s.is_empty()).collect();
    if segments.first() == Some(&"s") {
        segments.remove(0);
    }
    let code_segment = segments.last()?;
    let (code, inline_pass) = match code_segment.split_once('-') {
        Some((code, pass)) => (code, Some(pass)),
        None => (*code_segment, None),
    };
    if !is_share_code(code) {
        return None;
    }

    let receive_code = url
        .query_pairs()
        .find(|(k, _)| k == "password" || k == "pwd")
        .map(|(_, v)| v.into_owned())
        .or_else(|| inline_pass.map(str::to_owned))
        .or_else(|| url.fragment().and_then(code_after_label))
        .or_else(|| code_after_label(&text[start + raw_url.len()..]))
        .filter(|p| is_receive_code(p));

    Some(ShareLink {
        share_code: code.to_ascii_lowercase(),
        receive_code,
    })
}

/// Finds a 4-character receive code following labels like `访问码：` in free text.
fn code_after_label(text: &str) -> Option<String> {
    for label in RECEIVE_CODE_LABELS {
        if let Some(pos) = text.find(label) {
            let candidate: String = text[pos + label.len()..]
                .trim_start_matches(|c: char| c == ':' || c == '：' || c.is_whitespace())
                .chars()
                .take_while(char::is_ascii_alphanumeric)
                .collect();
            if is_receive_code(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

fn is_share_code(s: &str) -> bool {
    (6..=32).contains(&s.len()) && s.chars().all(|c| c.is_ascii_alphanumeric())
}

fn is_receive_code(s: &str) -> bool {
    s.len() == 4 && s.chars().all(|c| c.is_ascii_alphanumeric())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(code: &str, pass: Option<&str>) -> Option<ShareLink> {
        let parsed = ShareLink {
            share_code: code.to_owned(),
            receive_code: pass.map(str::to_owned),
        };
        Some(parsed).filter(|l| !l.share_code.is_empty())
    }

    #[test]
    fn parses_standard_urls() {
        assert_eq!(
            parse_share_link("https://115.com/s/sw3abcd12x?password=ab12"),
            link("sw3abcd12x", Some("ab12"))
        );
        assert_eq!(
            parse_share_link("https://115cdn.com/s/swzq1234ab?password=Q9x2#"),
            link("swzq1234ab", Some("Q9x2"))
        );
        assert_eq!(
            parse_share_link("https://share.115.com/sw3abcd12x?password=ab12"),
            link("sw3abcd12x", Some("ab12"))
        );
        assert_eq!(
            parse_share_link("https://anxia.com/s/sw3abcd12x"),
            link("sw3abcd12x", None)
        );
        // 115 receive codes are case-sensitive: `ADSB` and `adsb` are different codes.
        assert_eq!(
            parse_share_link("https://115cdn.com/s/swhabc12xy?password=ADSB"),
            link("swhabc12xy", Some("ADSB"))
        );
    }

    #[test]
    fn parses_short_forms() {
        assert_eq!(
            parse_share_link(" sw3abcd12x-ab12 "),
            link("sw3abcd12x", Some("ab12"))
        );
        assert_eq!(
            parse_share_link("/sw3abcd12x-ab12/"),
            link("sw3abcd12x", Some("ab12"))
        );
        assert_eq!(parse_share_link("sw3abcd12x"), link("sw3abcd12x", None));
    }

    #[test]
    fn parses_pasted_share_message() {
        let msg = "链接：https://115cdn.com/s/swzq1234ab 访问码：k7m2\n复制这段内容打开115App";
        assert_eq!(parse_share_link(msg), link("swzq1234ab", Some("k7m2")));
        let hash = "https://115cdn.com/s/swzq1234ab?#\n提取码: Z1z1";
        assert_eq!(parse_share_link(hash), link("swzq1234ab", Some("Z1z1")));
    }

    #[test]
    fn rejects_garbage_and_foreign_hosts() {
        assert_eq!(parse_share_link(""), None);
        assert_eq!(parse_share_link("hello world"), None);
        assert_eq!(parse_share_link("https://example.com/s/sw3abcd12x"), None);
        assert_eq!(parse_share_link("sw3abcd12x-toolong"), None);
    }
}
