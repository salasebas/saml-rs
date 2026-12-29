//! `Cookie` headers around a correlation cookie, as a browser can send them.

/// Pairs that a sibling host can set with a parent `Domain`.
fn forged(pair: &str) -> [Vec<u8>; 5] {
    [
        pair.replacen("__Host-", "__Host%2D", 1),
        pair.replacen("__Host-", "%5F%5FHost-", 1),
        format!("\u{a0}{pair}"),
        format!("\u{2000}{pair}"),
        format!("\u{85}{pair}"),
    ]
    .map(String::into_bytes)
}

fn with_wrong_secret(pair: &str) -> String {
    let name = pair.split('=').next().unwrap_or_default();
    format!("{name}={}", "0".repeat(64))
}

/// Headers that cannot finish the attempt behind `pair`, with the HTTP status.
pub(crate) fn refused(pair: &str) -> Vec<(Vec<Vec<u8>>, u16)> {
    let wrong = with_wrong_secret(pair).into_bytes();
    let genuine = pair.as_bytes();
    let mut cases = Vec::new();
    for forged in forged(pair) {
        cases.extend([
            (vec![[&wrong[..], &forged].join(&b"; "[..])], 400),
            (vec![[&forged[..], &wrong].join(&b"; "[..])], 400),
            (vec![[b"theme=dark", &forged[..]].join(&b"; "[..])], 403),
            (vec![forged], 403),
        ]);
    }
    cases.extend([
        (vec![[genuine, genuine].join(&b"; "[..])], 400),
        (vec![genuine.to_vec(), genuine.to_vec()], 400),
        (vec![[genuine, wrong.as_slice()].join(&b"; "[..])], 400),
    ]);
    cases
}

pub(crate) fn show(headers: &[Vec<u8>]) -> String {
    let lines: Vec<_> = headers
        .iter()
        .map(|v| v.escape_ascii().to_string())
        .collect();
    lines.join(" | ")
}

pub(crate) fn accepted(pair: &str, unrelated: &[u8]) -> Vec<Vec<u8>> {
    let forged = forged(&with_wrong_secret(pair)).join(&b"; "[..]);
    vec![
        [unrelated, &forged].join(&b"; "[..]),
        [pair.as_bytes(), unrelated, &forged].join(&b"; "[..]),
    ]
}

pub(crate) const NON_ASCII: &[u8] = b"lang=espa\xc3\xb1ol; old=espa\xf1ol";
