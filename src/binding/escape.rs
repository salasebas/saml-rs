#[cfg(any(crypto, test))]
pub(crate) fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\t', "&#9;")
        .replace('\n', "&#10;")
        .replace('\r', "&#13;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_escape_golden() {
        assert_eq!(
            xml_escape("a & b <c> \"d\" 'e'\tf\ng\rh"),
            "a &amp; b &lt;c&gt; &quot;d&quot; &apos;e&apos;&#9;f&#10;g&#13;h"
        );
    }
}
