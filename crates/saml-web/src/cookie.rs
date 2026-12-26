/// A cookie that a request holds more than once, or whose value is not UTF-8.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("repeated or unreadable cookie")]
#[non_exhaustive]
pub struct InvalidCookie;

/// Read one cookie from the raw values of a request's `Cookie` headers.
///
/// The name must match byte for byte. A browser applies the rules of a
/// `__Host-` or `__Secure-` prefix to the name as the server wrote it, so a
/// name that has the prefix only after percent-decoding or after removing
/// Unicode white space is a different cookie. Only spaces and tabs around a
/// pair are ignored, as browsers do. The other cookies can hold any bytes.
///
/// `name` is a cookie name as you set it: not empty, and without `=`, `;`,
/// spaces, or tabs. The function does not check it.
///
/// Pass every `Cookie` header as the client sent it. Middleware that decodes
/// cookies and writes the header again removes this protection.
///
/// # Errors
/// Returns [`InvalidCookie`] if the name occurs twice, because the order does
/// not tell which one the server set, or if the value is not UTF-8.
pub fn request_cookie<'a>(
    headers: impl IntoIterator<Item = &'a [u8]>,
    name: &str,
) -> Result<Option<&'a str>, InvalidCookie> {
    let mut matches = headers
        .into_iter()
        .flat_map(|header| header.split(|byte| *byte == b';'))
        .filter_map(|pair| {
            trim_spaces_and_tabs(pair)
                .strip_prefix(name.as_bytes())?
                .strip_prefix(b"=")
        });
    let value = matches.next();
    if matches.next().is_some() {
        return Err(InvalidCookie);
    }
    value
        .map(|value| std::str::from_utf8(value).map_err(|_| InvalidCookie))
        .transpose()
}

fn trim_spaces_and_tabs(mut bytes: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] | [rest @ .., b' ' | b'\t'] = bytes {
        bytes = rest;
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAME: &str = "__Host-id";

    fn read<'a>(headers: &[&'a [u8]]) -> Result<Option<&'a str>, InvalidCookie> {
        request_cookie(headers.iter().copied(), NAME)
    }

    #[test]
    fn the_exact_name_matches_beside_any_other_cookie() {
        for header in [
            &b"__Host-id=v"[..],
            b"lang=espa\xc3\xb1ol; old=espa\xf1ol;\t __Host-id=v \t;flag",
            b"\xc2\xa0__Host-id=x; __Host%2Did=x; __Host-id=v",
            b"__Host-id=v; %5F%5FHost-id=x; __host-id=x; __Host-id2=x; =__Host-id=x",
        ] {
            assert_eq!(read(&[header]), Ok(Some("v")), "{}", header.escape_ascii());
        }
        assert_eq!(read(&[b"a=b", b"__Host-id=v"]), Ok(Some("v")));
        assert_eq!(read(&[b"__Host-id=a=b"]), Ok(Some("a=b")));
        assert_eq!(read(&[b"__Host-id="]), Ok(Some("")));
    }

    #[test]
    fn a_name_that_only_normalizes_to_the_prefix_is_another_cookie() {
        for header in [
            &b"__Host%2Did=v"[..],
            b"%5F%5FHost-id=v",
            b"\xc2\xa0__Host-id=v",
            b"\xe2\x80\x80__Host-id=v",
            b"\xc2\x85__Host-id=v",
            b"\xa0__Host-id=v",
            b"\x0b__Host-id=v",
            b"__Host-id\xc2\xa0=v",
            b"__Host-id =v",
            b"__host-id=v",
            b"__Host-id",
            b"",
        ] {
            assert_eq!(read(&[header]), Ok(None), "{}", header.escape_ascii());
        }
        assert_eq!(read(&[]), Ok(None));
    }

    #[test]
    fn a_repeated_or_unreadable_cookie_is_refused() {
        for headers in [
            &[&b"__Host-id=v; __Host-id=v"[..]][..],
            &[b"__Host-id=v", b"a=b; __Host-id=w"],
            &[b"__Host-id=; __Host-id=v"],
            &[b"__Host-id=\xff"],
        ] {
            assert_eq!(read(headers), Err(InvalidCookie));
        }
    }
}
