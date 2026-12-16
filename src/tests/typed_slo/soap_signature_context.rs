use super::*;
use crate::xml::protocol_element::parse_saml_with_limits;
use bergshamra::{DsigContext, KeysManager};
use saml_rs::{XmlLimits, XmlSignatureProfile};

const XML_LANG: &str = r#" xml:lang="en""#;

/// Sign `message` with inclusive canonicalization inside a SOAP envelope
/// whose `Body` carries `body_attributes`.
fn signed_in_body(
    message: &str,
    id: &str,
    body_attributes: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let signature = format!(
        r##"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
          <ds:SignedInfo>
            <ds:CanonicalizationMethod Algorithm="{C14N}"/>
            <ds:SignatureMethod Algorithm="{RSA_SHA256}"/>
            <ds:Reference URI="#{id}">
              <ds:Transforms>
                <ds:Transform Algorithm="{ENVELOPED_SIGNATURE}"/>
                <ds:Transform Algorithm="{C14N}"/>
              </ds:Transforms>
              <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
              <ds:DigestValue/>
            </ds:Reference>
          </ds:SignedInfo>
          <ds:SignatureValue/>
        </ds:Signature>"##
    );
    let message = message.replacen("</saml:Issuer>", &format!("</saml:Issuer>{signature}"), 1);
    let envelope = format!(
        r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body{body_attributes}>{message}</soap:Body></soap:Envelope>"#
    );
    let mut keys = KeysManager::new();
    keys.add_key(read_private_key(PRIVKEY, None)?);
    Ok(bergshamra::sign(&DsigContext::new(keys), &envelope)?)
}

/// Canonical XML 1.0 gives the signed message the `xml:lang` that its
/// envelope puts in scope, so the signature covers that attribute.
#[test]
fn soap_logout_request_signature_covers_the_xml_lang_its_envelope_scopes(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, _) = descriptors(&sp, &idp)?;
    let id = "_soap_request_signed_with_xml_lang";
    let xml = logout_request_xml(id, SP_ENTITY_ID, None);
    let receive = |envelope: &str| {
        idp.receive_slo(
            &sp_descriptor,
            Inbound::soap(envelope, SoapChannel::unattested()),
            validation(),
        )
    };

    let received = receive(&signed_in_body(&xml, id, XML_LANG)?)?;
    assert_eq!(received.message().id().as_str(), id);

    let added_after_signing =
        signed_in_body(&xml, id, "")?.replacen("<soap:Body>", &format!("<soap:Body{XML_LANG}>"), 1);
    match receive(&added_after_signing) {
        Err(SamlError::SignatureVerification { .. }) => Ok(()),
        other => Err(format!("expected SignatureVerification, got {other:?}").into()),
    }
}

#[test]
fn soap_logout_response_verifies_with_the_xml_lang_its_envelope_scopes(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (_, idp_descriptor) = descriptors(&sp, &idp)?;
    let started = sp.start_slo(&idp_descriptor, &subject()?, StartSlo::soap())?;
    let id = "_soap_response_signed_with_xml_lang";
    let xml = logout_response_xml(
        id,
        IDP_ENTITY_ID,
        started.pending.request_id().as_str(),
        None,
    );
    let envelope = signed_in_body(&xml, id, XML_LANG)?;
    let completed = sp.finish_slo(
        &idp_descriptor,
        &started.pending,
        Inbound::soap(envelope.as_str(), SoapChannel::unattested()),
        validation(),
    )?;
    assert_eq!(completed.response().id().as_str(), id);
    Ok(())
}

const ENVELOPE_ELEMENTS: [&str; 2] = ["soap:Envelope", "soap:Body"];

/// Write `declaration` after the name of the one `element` start tag in
/// `xml`.
fn declare(
    xml: &str,
    element: &str,
    declaration: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let name = format!("<{element}");
    let starts: Vec<usize> = xml
        .match_indices(&name)
        .map(|(at, _)| at + name.len())
        .filter(|end| matches!(xml.as_bytes().get(*end), Some(b' ' | b'>')))
        .collect();
    let [end] = starts[..] else {
        return Err(format!("expected one {element} start tag").into());
    };
    let mut declared = xml.to_owned();
    declared.insert_str(end, declaration);
    Ok(declared)
}

fn signed_soap_envelope(xml: &str) -> Result<String, Box<dyn std::error::Error>> {
    let key = read_private_key(PRIVKEY, None)?;
    let signed = sign_saml_xml(xml, true, &key, CERT, RSA_SHA256, &[], None)?;
    Ok(SoapResponse::try_new(&signed)?.envelope().to_string())
}

fn signed_soap_logout_request(id: &str) -> Result<String, Box<dyn std::error::Error>> {
    let not_on_or_after = saml_rs::tests::engine::iso8601_offset(10 * 60);
    signed_soap_envelope(&logout_request_xml(id, SP_ENTITY_ID, None).replacen(
        r#"IssueInstant="2000-01-01T00:00:00Z""#,
        &format!(r#"IssueInstant="2000-01-01T00:00:00Z" NotOnOrAfter="{not_on_or_after}""#),
        1,
    ))
}

fn read_logout_request(request: &LogoutRequest) -> String {
    format!(
        "id={:?} issue_instant={:?} not_on_or_after={:?} destination={:?} \
         name_id={:?} session_indexes={:?} reason={:?}",
        request.id(),
        request.issue_instant(),
        request.not_on_or_after(),
        request.destination(),
        request.name_id(),
        request.session_indexes(),
        request.reason(),
    )
}

/// Namespaces in XML 1.0 §3 makes `xmlns:<prefix>` a declaration, not an
/// attribute. The receiver reads the message from a copy of the body element
/// that declares each namespace the envelope puts in scope, so each
/// declaration reaches the message it reads.
#[test]
fn declarations_on_the_soap_envelope_change_no_value_the_identity_provider_reads(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, _) = descriptors(&sp, &idp)?;
    let envelope = signed_soap_logout_request("_soap_request_with_declarations")?;
    let receive = |envelope: &str| {
        idp.receive_slo(
            &sp_descriptor,
            Inbound::soap(envelope, SoapChannel::unattested()),
            validation(),
        )
    };
    let expected = read_logout_request(receive(&envelope)?.message());
    let mut failures = Vec::new();
    for element in ENVELOPE_ELEMENTS {
        for declaration in [
            r#" xmlns:ID="_fresh""#,
            r#" xmlns:IssueInstant="2026-07-15T11:00:00Z""#,
            r#" xmlns:NotOnOrAfter="2099-01-01T00:00:00Z""#,
        ] {
            match receive(&declare(&envelope, element, declaration)?) {
                Ok(received) if read_logout_request(received.message()) == expected => {}
                Ok(received) => failures.push(format!(
                    "{element}{declaration}: read {}",
                    read_logout_request(received.message())
                )),
                Err(error) => {
                    failures.push(format!("{element}{declaration}: refused with {error:?}"))
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

/// The replay key is the `ID` that the verified signature references.
#[test]
fn a_soap_logout_request_sent_again_under_another_id_declaration_is_a_replay(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, _) = descriptors(&sp, &idp)?;
    let id = "_soap_request_sent_again";
    let envelope = signed_soap_logout_request(id)?;
    let mut cache = saml_rs::InMemoryReplayCache::default();
    idp.receive_slo(
        &sp_descriptor,
        Inbound::soap(envelope.as_str(), SoapChannel::unattested()),
        validation_with_cache(&mut cache),
    )?;
    for element in ENVELOPE_ELEMENTS {
        let again = declare(&envelope, element, r#" xmlns:ID="_fresh""#)?;
        match idp.receive_slo(
            &sp_descriptor,
            Inbound::soap(again.as_str(), SoapChannel::unattested()),
            validation_with_cache(&mut cache),
        ) {
            Err(SamlError::ReplayDetected { key }) => {
                assert_eq!(key.cache_key(), format!("logout_request_id:{id}"));
            }
            other => {
                return Err(format!("{element}: expected ReplayDetected, got {other:?}").into())
            }
        }
    }
    Ok(())
}

/// The response answers the request that its signed `InResponseTo` names.
#[test]
fn a_soap_logout_response_completes_only_the_request_its_signature_answers(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (_, idp_descriptor) = descriptors(&sp, &idp)?;
    let answered = sp.start_slo(&idp_descriptor, &subject()?, StartSlo::soap())?;
    let other = sp.start_slo(&idp_descriptor, &subject()?, StartSlo::soap())?;
    let id = "_soap_response_with_declarations";
    let envelope = signed_soap_envelope(&logout_response_xml(
        id,
        IDP_ENTITY_ID,
        answered.pending.request_id().as_str(),
        None,
    ))?;
    let declaration = format!(
        r#" xmlns:InResponseTo="{}""#,
        other.pending.request_id().as_str()
    );
    for element in ENVELOPE_ELEMENTS {
        let declared = declare(&envelope, element, &declaration)?;
        let finish = |pending: &PendingLogoutRequest| {
            sp.finish_slo(
                &idp_descriptor,
                pending,
                Inbound::soap(declared.as_str(), SoapChannel::unattested()),
                validation(),
            )
        };
        match finish(&other.pending) {
            Err(SamlError::InResponseToMismatch { .. }) => {}
            result => {
                return Err(
                    format!("{element}: expected InResponseToMismatch, got {result:?}").into(),
                )
            }
        }
        assert_eq!(finish(&answered.pending)?.response().id().as_str(), id);
    }
    Ok(())
}

/// Sign `message` with exclusive canonicalization inside a SOAP envelope, with
/// a reference to `reference`.
fn signed_in_body_through(
    message: &str,
    reference: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let signature = format!(
        r##"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{EXC_C14N}"/><ds:SignatureMethod Algorithm="{RSA_SHA256}"/><ds:Reference URI="#{reference}"><ds:Transforms><ds:Transform Algorithm="{ENVELOPED_SIGNATURE}"/><ds:Transform Algorithm="{EXC_C14N}"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature>"##
    );
    let message = message.replacen("</saml:Issuer>", &format!("</saml:Issuer>{signature}"), 1);
    let envelope = format!(
        r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>{message}</soap:Body></soap:Envelope>"#
    );
    let mut keys = KeysManager::new();
    keys.add_key(read_private_key(PRIVKEY, None)?);
    Ok(bergshamra::sign(&DsigContext::new(keys), &envelope)?)
}

/// Namespaces in XML 1.0 §6.2 makes `x:ID` an attribute other than `ID`. The
/// protocol profile refuses a SOAP `LogoutRequest` with `x:ID` before its
/// signature is checked, as on the browser bindings. The SOAP body verifier,
/// which artifact resolution and name identifier management also use, takes
/// the message `ID` from the unqualified attribute, and the XML signature
/// library resolves a reference through the first attribute named `ID` in any
/// namespace. The verifier refuses a reference through `x:ID`, or one through
/// `ID` that the library cannot resolve.
#[test]
fn an_id_in_a_namespace_does_not_identify_a_signed_soap_logout_request(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, _) = descriptors(&sp, &idp)?;
    let id = "_soap_request_with_a_qualified_id";
    let receive = |envelope: &str| {
        idp.receive_slo(
            &sp_descriptor,
            Inbound::soap(envelope, SoapChannel::unattested()),
            validation(),
        )
    };
    let unqualified = format!(r#"ID="{id}""#);
    let qualified = r#"xmlns:x="urn:example:x" x:ID="_qualified""#;
    let with_ids =
        |ids: &str| logout_request_xml(id, SP_ENTITY_ID, None).replacen(&unqualified, ids, 1);
    let unqualified_first = format!("{unqualified} {qualified}");
    let qualified_first = format!("{qualified} {unqualified}");

    let control = signed_in_body_through(&logout_request_xml(id, SP_ENTITY_ID, None), id)?;
    assert_eq!(receive(&control)?.message().id().as_str(), id);

    let through_id = signed_in_body_through(&with_ids(&unqualified_first), id)?;
    let through_qualified_id = signed_in_body_through(&with_ids(&qualified_first), "_qualified")?;
    let refusals = [
        ("signed through ID", through_id.clone()),
        ("signed through x:ID", through_qualified_id.clone()),
        (
            "signed through x:ID, then ID written first",
            through_qualified_id.replacen(&qualified_first, &unqualified_first, 1),
        ),
        (
            "signed through ID, then x:ID written first",
            through_id.replacen(&unqualified_first, &qualified_first, 1),
        ),
    ];
    let mut failures = Vec::new();
    for (case, envelope) in &refusals {
        match receive(envelope) {
            Err(SamlError::ProtocolProfile(message))
                if message == "attribute ID on LogoutRequest must be unqualified" => {}
            other => failures.push(format!("{case}: {other:?}")),
        }
    }
    let verify_body = |envelope: &str| -> Result<(), SamlError> {
        let body = crate::soap::read_soap_body(envelope, XmlLimits::default())?;
        let message = parse_saml_with_limits(&body.xml, XmlLimits::default())?;
        body.verify_signature_if_present(
            envelope,
            &message,
            &[CERT.to_string()],
            None,
            XmlSignatureProfile::AllowWeakAlgorithms,
        )
    };
    for (case, envelope) in &refusals[1..] {
        match (*case, verify_body(envelope)) {
            (
                "signed through x:ID" | "signed through x:ID, then ID written first",
                Err(SamlError::SignedReferenceMismatch),
            )
            | (
                "signed through ID, then x:ID written first",
                Err(SamlError::SignatureVerification {
                    reason: SignatureVerificationReason::XmlSignature,
                }),
            ) => {}
            (case, other) => failures.push(format!("SOAP body verifier, {case}: {other:?}")),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

const XPATH: &str = "http://www.w3.org/TR/1999/REC-xpath-19991116";

/// A `LogoutRequest` with an unsigned signature template whose reference has
/// `uri` and `transforms`. Every refusal below comes before the signature
/// value is checked.
fn logout_request_with_signature_shape(id: &str, uri: &str, transforms: &[&str]) -> String {
    let transforms: String = transforms
        .iter()
        .map(|algorithm| format!(r#"<ds:Transform Algorithm="{algorithm}"/>"#))
        .collect();
    let signature = format!(
        r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{EXC_C14N}"/><ds:SignatureMethod Algorithm="{RSA_SHA256}"/><ds:Reference URI="{uri}"><ds:Transforms>{transforms}</ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature>"#
    );
    logout_request_xml(id, SP_ENTITY_ID, None).replacen(
        "</saml:Issuer>",
        &format!("</saml:Issuer>{signature}"),
        1,
    )
}

/// SOAP logout checks that the reference names the message `ID` before the
/// shape check that every received signature goes through, so each shape gets
/// one error on each binding, the one its migration guide names.
#[test]
fn each_logout_signature_shape_is_refused_with_one_error_on_each_binding(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, _) = descriptors(&sp, &idp)?;
    let id = "_logout_request_with_a_signature_shape";
    let enveloped_exclusive = [ENVELOPED_SIGNATURE, EXC_C14N];
    let own_reference = format!("#{id}");
    let xpointer = format!("#xpointer(id('{id}'))");
    let unsupported_uri = |error: &SamlError| {
        matches!(
            error,
            SamlError::ReferenceResolution {
                reason: saml_rs::error::ReferenceResolutionReason::UnsupportedReferenceUri
            }
        )
    };
    let mismatch = |error: &SamlError| matches!(error, SamlError::SignedReferenceMismatch);
    let unsupported_algorithm =
        |error: &SamlError| matches!(error, SamlError::AlgorithmUnsupported);
    type Expected = fn(&SamlError) -> bool;
    let cases: [(&str, &str, &[&str], Expected, Expected); 6] = [
        (
            "XPointer ID",
            &xpointer,
            &enveloped_exclusive,
            mismatch,
            unsupported_uri,
        ),
        (
            "empty URI",
            "",
            &enveloped_exclusive,
            mismatch,
            unsupported_uri,
        ),
        (
            "XPointer root",
            "#xpointer(/)",
            &enveloped_exclusive,
            mismatch,
            unsupported_uri,
        ),
        (
            "XPath transform",
            &own_reference,
            &[ENVELOPED_SIGNATURE, XPATH],
            unsupported_algorithm,
            unsupported_algorithm,
        ),
        (
            "second canonicalization",
            &own_reference,
            &[ENVELOPED_SIGNATURE, EXC_C14N, EXC_C14N],
            mismatch,
            mismatch,
        ),
        (
            "canonicalization first",
            &own_reference,
            &[EXC_C14N, ENVELOPED_SIGNATURE],
            mismatch,
            mismatch,
        ),
    ];
    let mut failures = Vec::new();
    for (case, uri, transforms, soap_error, post_error) in cases {
        let xml = logout_request_with_signature_shape(id, uri, transforms);
        let soap = idp.receive_slo(
            &sp_descriptor,
            Inbound::soap(
                format!(
                    r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>{xml}</soap:Body></soap:Envelope>"#
                ),
                SoapChannel::unattested(),
            ),
            validation(),
        );
        let post = idp.receive_slo(
            &sp_descriptor,
            Inbound::post(vec![FormField::new(
                "SAMLRequest",
                STANDARD.encode(xml.as_bytes()),
            )]),
            validation(),
        );
        for (binding, result, expected) in [("SOAP", soap, soap_error), ("POST", post, post_error)]
        {
            match result {
                Err(error) if expected(&error) => {}
                other => failures.push(format!(
                    "{binding} {case}: {:?}",
                    other.map(|received| received.message().id().as_str().to_owned())
                )),
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}
