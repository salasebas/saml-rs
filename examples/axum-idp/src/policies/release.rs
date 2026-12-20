use saml_rs::{
    metadata::AttributeConsumingServiceSelection as Selection, Attribute, AttributeNameFormat,
    Attributes,
};

use super::{LIBRARY, REPORTS};

pub(super) fn for_alice(peer: &str, selection: Selection) -> Option<Attributes> {
    let authorized = match peer {
        LIBRARY => AttributeNameFormat::Basic.text("mail", ["alice@example.com"]),
        REPORTS => Attribute::text("groups", ["reader", "staff"]),
        _ => return None,
    };
    match selection {
        Selection::Requested(service) | Selection::Default(service) => {
            service.filter_text_attributes([authorized])
        }
        Selection::Unspecified => Some(Attributes::new([])),
        _ => None,
    }
}
