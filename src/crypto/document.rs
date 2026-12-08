use crate::error::{xml_err, ResourceLimit, SamlError};
use bergshamra::xml::uppsala::{self, parser::DEFAULT_MAX_DEPTH, XmlError};
use bergshamra::xml::Document;

// bergshamra's `decrypt` parses with uppsala's default depth cap, and its
// canonicalization recurses once per nesting level, so a deeper cap could
// exhaust the thread stack.
const MAX_DEPTH: u32 = DEFAULT_MAX_DEPTH;

pub(crate) fn parse_document(xml: &str) -> Result<Document<'_>, SamlError> {
    uppsala::parse(xml).map_err(|error| {
        if exceeds_depth_cap(&error) {
            SamlError::LimitExceeded {
                limit: ResourceLimit::XmlDepth,
                maximum: MAX_DEPTH as usize,
            }
        } else {
            xml_err(error)
        }
    })
}

// uppsala names its depth cap only in the message text.
fn exceeds_depth_cap(error: &XmlError) -> bool {
    matches!(
        error,
        XmlError::Parse(parse)
            if parse.message == format!("Element nesting exceeds maximum depth of {MAX_DEPTH}")
    )
}
