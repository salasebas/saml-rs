use crate::model::EndpointUrl;
use crate::xml::is_xml_char;

/// HTML form field emitted or consumed by browser POST bindings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormField {
    name: String,
    value: String,
}

impl FormField {
    /// Create a form field.
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }

    /// Field name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Field value.
    pub fn value(&self) -> &str {
        &self.value
    }

    pub(crate) fn into_pair(self) -> (String, String) {
        (self.name, self.value)
    }
}

/// Typed auto-submit POST form data.
///
/// Send [`Self::to_html_document`] as the page, or render [`Self::action`]
/// and [`Self::fields`] in your own XHTML document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostForm {
    action: EndpointUrl,
    fields: Vec<FormField>,
}

const AUTO_SUBMIT_SCRIPT: &str =
    r#"document.forms[0].style.display="none";document.forms[0].submit();"#;

impl PostForm {
    /// The Content-Security-Policy hash source of the script in
    /// [`Self::to_html_document`], quotes included.
    ///
    /// Add it to `script-src` so a policy that blocks inline scripts still
    /// lets the page submit itself.
    pub const AUTO_SUBMIT_SCRIPT_HASH: &'static str =
        "'sha256-PMOruuFKOLt7NAaOeLVx1rpXwfk/0GE1q02lMAJ/sQ8='";

    pub(crate) fn new(action: EndpointUrl, fields: Vec<FormField>) -> Self {
        Self { action, fields }
    }

    /// Write the form as an XHTML 1.0 page that the browser POSTs on load.
    ///
    /// The page holds one form with `method="post"`, [`Self::action`] as its
    /// action, and one hidden control for each of [`Self::fields`], in order.
    /// It sets no `enctype`, so the browser sends
    /// `application/x-www-form-urlencoded`, as HTTP-POST-SimpleSign requires.
    /// The action and every field name and value are escaped for an XHTML
    /// attribute: `&`, `<`, `>`, `"`, and `'` become entities, and tab, CR,
    /// and LF become character references, so a `RelayState` arrives
    /// unchanged.
    ///
    /// A script hides the form and submits it. When scripting is off, or a
    /// Content-Security-Policy blocks the script, the page shows a
    /// **Continue** button that submits the form. To let the script run under
    /// a policy without `'unsafe-inline'`, add
    /// [`Self::AUTO_SUBMIT_SCRIPT_HASH`] to `script-src`. A policy with
    /// `form-action` must also allow the origin of [`Self::action`].
    ///
    /// Send the page as `text/html; charset=utf-8`, with the headers of
    /// [`Outbound::headers`](crate::Outbound::headers).
    ///
    /// # Examples
    ///
    /// ```
    /// use saml_rs::StartSso;
    /// # use saml_rs::{
    /// #     AcsEndpoint, EntityId, IdentityProvider, IdpConfig, IdpDescriptor, MetadataTrustPolicy,
    /// #     ServiceProvider, SpConfig, SsoEndpoint,
    /// # };
    /// #
    /// # fn main() -> Result<(), saml_rs::SamlError> {
    /// # if cfg!(not(crypto)) { return Ok(()); }
    /// # let sp = ServiceProvider::new(
    /// #     SpConfig::builder(
    /// #         EntityId::try_new("https://sp.example.com/metadata")?,
    /// #         AcsEndpoint::post("https://sp.example.com/acs")?,
    /// #     )
    /// #     .build()?,
    /// # );
    /// # let idp = IdentityProvider::new(
    /// #     IdpConfig::builder(
    /// #         EntityId::try_new("https://idp.example.com/metadata")?,
    /// #         SsoEndpoint::post("https://idp.example.com/sso")?,
    /// #     )
    /// #     .build()?,
    /// # );
    /// # let idp = IdpDescriptor::from_metadata_xml(
    /// #     EntityId::try_new("https://idp.example.com/metadata")?,
    /// #     idp.metadata_xml(),
    /// #     MetadataTrustPolicy::Unverified,
    /// # )?;
    /// let started = sp.start_sso(&idp, StartSso::post())?;
    /// let page = started.outbound.post_form()?.to_html_document();
    /// assert!(page.contains(r#"<form method="post" action="https://idp.example.com/sso">"#));
    /// # Ok(()) }
    /// ```
    pub fn to_html_document(&self) -> String {
        let mut page = String::from(concat!(
            r#"<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">"#,
            "\n",
            r#"<html xmlns="http://www.w3.org/1999/xhtml" xml:lang="en" lang="en">"#,
            "\n<head>\n",
            r#"<meta http-equiv="Content-Type" content="text/html; charset=utf-8" />"#,
            "\n<title>Continue</title>\n</head>\n<body>\n",
            r#"<form method="post" action=""#,
        ));
        push_attribute_value(&mut page, self.action.as_str());
        page.push_str("\">\n<div>\n");
        for field in &self.fields {
            page.push_str(r#"<input type="hidden" name=""#);
            push_attribute_value(&mut page, field.name());
            page.push_str(r#"" value=""#);
            push_attribute_value(&mut page, field.value());
            page.push_str("\" />\n");
        }
        page.push_str(concat!(
            r#"<input type="submit" value="Continue" />"#,
            "\n</div>\n</form>\n",
            r#"<script type="text/javascript">"#,
        ));
        page.push_str(AUTO_SUBMIT_SCRIPT);
        page.push_str("</script>\n</body>\n</html>\n");
        page
    }

    /// Form action URL.
    pub fn action(&self) -> &EndpointUrl {
        &self.action
    }

    /// Hidden fields.
    pub fn fields(&self) -> &[FormField] {
        &self.fields
    }

    /// Value of the hidden field named `name`, if the form has one.
    ///
    /// A form this crate builds has at most one field per name.
    pub fn value(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|field| field.name() == name)
            .map(FormField::value)
    }
}

fn push_attribute_value(page: &mut String, value: &str) {
    for character in value.chars() {
        match character {
            '&' => page.push_str("&amp;"),
            '<' => page.push_str("&lt;"),
            '>' => page.push_str("&gt;"),
            '"' => page.push_str("&quot;"),
            '\'' => page.push_str("&#39;"),
            '\t' => page.push_str("&#9;"),
            '\n' => page.push_str("&#10;"),
            '\r' => page.push_str("&#13;"),
            other => page.push(other),
        }
    }
}

/// XML cannot represent a character outside its `Char` production, and HTML
/// form submission sends a CR or LF outside a CRLF pair as CRLF.
pub(crate) fn form_submits_unchanged(value: &str) -> bool {
    value.chars().all(is_xml_char) && !value.replace("\r\n", "").contains(['\r', '\n'])
}
