use super::{IdpDescriptor, NameIdFormat};

/// The overlap between SP preferences and the IdP's advertised NameID formats.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "Declarations are absent, have a match, or have no match"
)]
pub enum NameIdFormatSelection {
    /// The first SP preference whose URI the IdP advertises.
    Selected(NameIdFormat),
    /// The IdP lists formats, but none match the SP preferences.
    NoMatch,
    /// The IdP lists no formats. Its support is unknown.
    NotAdvertised,
}

impl IdpDescriptor {
    /// Select the first preference advertised by the IdP, comparing URIs exactly.
    ///
    /// An empty preference list matches nothing. `Unspecified` matches only its
    /// own URI. A match does not guarantee issuance for a particular account.
    ///
    /// This leaves SSO unchanged. To request the selected format, pass it to
    /// [`SpConfigBuilder::name_id_format`](crate::SpConfigBuilder::name_id_format)
    /// before adding any other formats.
    pub fn select_name_id_format(&self, preferences: &[NameIdFormat]) -> NameIdFormatSelection {
        let advertised = self.name_id_formats();
        if advertised.is_empty() {
            return NameIdFormatSelection::NotAdvertised;
        }
        for preference in preferences {
            if advertised
                .iter()
                .any(|format| format.as_uri() == preference.as_uri())
            {
                return NameIdFormatSelection::Selected(preference.clone());
            }
        }
        NameIdFormatSelection::NoMatch
    }
}
