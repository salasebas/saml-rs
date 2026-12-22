use super::{missing_binding_parameter, single_param, FlowOptions, HttpRequest};
use crate::constants::{Binding, ParserType};
use crate::error::{SamlError, SignatureVerificationReason};
use crate::model::RelayState;

fn decoded_octet_params(octet: &str) -> Vec<(String, String)> {
    url::form_urlencoded::parse(octet.as_bytes())
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect()
}

fn detached_signature_verification() -> SamlError {
    SamlError::SignatureVerification {
        reason: SignatureVerificationReason::BindingSignature,
    }
}

fn received_relay_state(value: Option<&str>) -> Result<Option<RelayState>, SamlError> {
    value
        .map(|value| RelayState::received(value.to_owned()))
        .transpose()
}

fn ensure_redirect_octet_matches_consumed_fields(
    parser_type: ParserType,
    request: &HttpRequest,
    sig_alg: &str,
    octet: &str,
) -> Result<(), SamlError> {
    let direction = parser_type.query_param();
    let signed = decoded_octet_params(octet);
    if single_param(&signed, "Signature")?.is_some() {
        return Err(detached_signature_verification());
    }

    let signed_message =
        single_param(&signed, direction)?.ok_or_else(|| missing_binding_parameter(direction))?;
    let consumed_message = request
        .query_get(direction)?
        .ok_or_else(|| missing_binding_parameter(direction))?;
    if signed_message != consumed_message {
        return Err(detached_signature_verification());
    }

    let signed_sig_alg =
        single_param(&signed, "SigAlg")?.ok_or_else(|| missing_binding_parameter("SigAlg"))?;
    if signed_sig_alg != sig_alg {
        return Err(detached_signature_verification());
    }

    let signed_relay_state = single_param(&signed, "RelayState")?;
    let consumed_relay_state = request.query_get("RelayState")?;
    if signed_relay_state != consumed_relay_state {
        return Err(SamlError::RelayStateMismatch {
            expected: received_relay_state(signed_relay_state)?,
            actual: received_relay_state(consumed_relay_state)?,
        });
    }

    Ok(())
}

fn ensure_simplesign_octet_matches_consumed_fields(
    parser_type: ParserType,
    request: &HttpRequest,
    xml: &str,
    sig_alg: &str,
    octet: &str,
) -> Result<(), SamlError> {
    let direction = parser_type.query_param();
    let relay_state = request.body_get("RelayState")?;
    let expected = crate::binding::build_simplesign_octet(direction, xml, relay_state, sig_alg);

    if octet == expected {
        Ok(())
    } else {
        Err(detached_signature_verification())
    }
}

fn ensure_detached_octet_matches_consumed_fields(
    binding: Binding,
    parser_type: ParserType,
    request: &HttpRequest,
    xml: &str,
    sig_alg: &str,
    octet: &str,
) -> Result<(), SamlError> {
    match binding {
        Binding::Redirect => {
            ensure_redirect_octet_matches_consumed_fields(parser_type, request, sig_alg, octet)
        }
        Binding::SimpleSign => ensure_simplesign_octet_matches_consumed_fields(
            parser_type,
            request,
            xml,
            sig_alg,
            octet,
        ),
        Binding::Post | Binding::Artifact | Binding::Soap => Ok(()),
    }
}

pub(super) fn verify_detached(
    binding: Binding,
    parser_type: ParserType,
    request: &HttpRequest,
    opts: &FlowOptions<'_>,
    xml: &str,
) -> Result<String, SamlError> {
    let get = |k: &'static str| -> Result<Option<&str>, SamlError> {
        match binding {
            Binding::Redirect => request.query_get(k),
            Binding::SimpleSign | Binding::Post | Binding::Artifact | Binding::Soap => {
                request.body_get(k)
            }
        }
    };
    let signature = get("Signature")?.ok_or(SamlError::SignatureMissing)?;
    let sig_alg = get("SigAlg")?.ok_or_else(|| missing_binding_parameter("SigAlg"))?;
    let octet = request
        .octet_string
        .as_deref()
        .ok_or_else(|| missing_binding_parameter("octet_string"))?;
    ensure_detached_octet_matches_consumed_fields(
        binding,
        parser_type,
        request,
        xml,
        sig_alg,
        octet,
    )?;
    if !crate::crypto::signature_profile::allows_signature_method(opts.xml_signatures, sig_alg) {
        return Err(SamlError::AlgorithmUnsupported);
    }
    crate::crypto::initialize_crypto_provider()?;

    let signature = crate::binding::decode_base64(signature)?;
    if let Some(secret) = opts
        .hmac_secret
        .filter(|_| bergshamra::crypto::sign::is_hmac_algorithm(sig_alg))
    {
        if crate::crypto::sign::verify_hmac_message_signature(octet, &signature, secret, sig_alg)? {
            return Ok(sig_alg.to_string());
        }
        return Err(failed_binding_signature(sig_alg)?);
    }

    let mut first_error = None;
    let mut tried_invalid = false;
    for cert in opts.signing_certs {
        match crate::crypto::sign::verify_message_signature_under_profile(
            octet,
            &signature,
            cert,
            sig_alg,
            opts.xml_signatures,
        ) {
            Ok(true) => return Ok(sig_alg.to_string()),
            Ok(false) => tried_invalid = true,
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
    }

    match first_error {
        Some(error) if !tried_invalid => Err(error),
        _ => Err(failed_binding_signature(sig_alg)?),
    }
}

fn failed_binding_signature(sig_alg: &str) -> Result<SamlError, SamlError> {
    Ok(
        if crate::crypto::signature_profile::provider_verifies_signature_method(sig_alg)? {
            detached_signature_verification()
        } else {
            SamlError::AlgorithmUnsupported
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::EntityId;
    use crate::constants::signature_algorithm::RSA_SHA256;
    use crate::tests::engine::test_flow_options;

    const SP_ENTITY_ID: &str = "https://sp.example.com/metadata";

    #[test]
    fn simplesign_octet_cannot_add_an_absent_relay_state() {
        let request = HttpRequest::default();
        assert!(matches!(
            ensure_simplesign_octet_matches_consumed_fields(
                ParserType::SamlRequest,
                &request,
                "<xml/>",
                "alg",
                "SAMLRequest=<xml/>&RelayState=&SigAlg=alg",
            ),
            Err(SamlError::SignatureVerification {
                reason: SignatureVerificationReason::BindingSignature,
            })
        ));
    }

    #[test]
    fn detached_verification_preserves_provider_error() -> Result<(), Box<dyn std::error::Error>> {
        let certificates = vec![crate::CertificatePem::new("not a certificate")];
        let sp = EntityId::try_new(SP_ENTITY_ID)?;
        let options = FlowOptions {
            signing_certs: &certificates,
            ..test_flow_options(Binding::Redirect, ParserType::SamlRequest, &sp)
        };
        let octet = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("SAMLRequest", "payload")
            .append_pair("SigAlg", RSA_SHA256)
            .finish();
        let request = HttpRequest {
            query: vec![
                ("SAMLRequest".into(), "payload".into()),
                ("SigAlg".into(), RSA_SHA256.into()),
                ("Signature".into(), "AA==".into()),
            ],
            octet_string: Some(octet),
            ..Default::default()
        };

        assert!(matches!(
            verify_detached(
                Binding::Redirect,
                ParserType::SamlRequest,
                &request,
                &options,
                "<samlp:AuthnRequest/>",
            ),
            Err(SamlError::Crypto { .. })
        ));
        Ok(())
    }

    fn verify_rsa_sha256_signature_as(
        sig_alg: &str,
        certificate: &str,
    ) -> Result<Result<String, SamlError>, Box<dyn std::error::Error>> {
        const SP_PRIVKEY: &str =
            include_str!("../../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");

        let key = crate::crypto::keys::read_private_key(SP_PRIVKEY, None)?;
        let sp = EntityId::try_new(SP_ENTITY_ID)?;
        let octet = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("SAMLRequest", "payload")
            .append_pair("SigAlg", sig_alg)
            .finish();
        let request = HttpRequest {
            query: vec![
                ("SAMLRequest".into(), "payload".into()),
                ("SigAlg".into(), sig_alg.into()),
                (
                    "Signature".into(),
                    crate::crypto::sign_octet_string(&octet, &key, RSA_SHA256)?,
                ),
            ],
            octet_string: Some(octet),
            ..Default::default()
        };
        let certificates = vec![crate::CertificatePem::new(certificate)];
        let options = FlowOptions {
            signing_certs: &certificates,
            ..test_flow_options(Binding::Redirect, ParserType::SamlRequest, &sp)
        };
        Ok(verify_detached(
            Binding::Redirect,
            ParserType::SamlRequest,
            &request,
            &options,
            "<samlp:AuthnRequest/>",
        ))
    }

    #[test]
    fn detached_key_of_another_type_fails_as_binding_signature(
    ) -> Result<(), Box<dyn std::error::Error>> {
        const EC_CERT: &str = include_str!("../../tests/fixtures/key/prime256v1/cert.pem");

        let result = verify_rsa_sha256_signature_as(RSA_SHA256, EC_CERT)?;
        assert!(
            matches!(
                result,
                Err(SamlError::SignatureVerification {
                    reason: SignatureVerificationReason::BindingSignature,
                })
            ),
            "{result:?}"
        );
        Ok(())
    }

    #[test]
    fn detached_sig_alg_the_provider_does_not_implement_fails_as_algorithm_unsupported(
    ) -> Result<(), Box<dyn std::error::Error>> {
        const SP_CERT: &str =
            include_str!("../../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer");

        let assert_algorithm_unsupported =
            |sig_alg: &str| -> Result<(), Box<dyn std::error::Error>> {
                let result = verify_rsa_sha256_signature_as(sig_alg, SP_CERT)?;
                assert!(
                    matches!(result, Err(SamlError::AlgorithmUnsupported)),
                    "{sig_alg}: {result:?}"
                );
                Ok(())
            };
        assert_algorithm_unsupported("urn:example:unknown-signature-method")?;
        #[cfg(any(feature = "crypto-aws-lc", feature = "crypto-fips"))]
        assert_algorithm_unsupported(bergshamra::core::algorithm::RSA_SHA224)?;
        Ok(())
    }

    #[test]
    fn detached_rolling_cert_unloadable_peer_keeps_invalid_verdict(
    ) -> Result<(), Box<dyn std::error::Error>> {
        const SP_PRIVKEY: &str =
            include_str!("../../tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem");
        const SP_CERT: &str =
            include_str!("../../tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer");

        let key = crate::crypto::keys::read_private_key(SP_PRIVKEY, None)?;
        let signature = crate::crypto::sign_octet_string("SAMLRequest=other", &key, RSA_SHA256)?;
        let octet = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("SAMLRequest", "payload")
            .append_pair("SigAlg", RSA_SHA256)
            .finish();
        let request = HttpRequest {
            query: vec![
                ("SAMLRequest".into(), "payload".into()),
                ("SigAlg".into(), RSA_SHA256.into()),
                ("Signature".into(), signature),
            ],
            octet_string: Some(octet),
            ..Default::default()
        };
        let garbage = crate::CertificatePem::new("not a certificate");
        let signer = crate::CertificatePem::new(SP_CERT);
        let sp = EntityId::try_new(SP_ENTITY_ID)?;

        for certificates in [vec![garbage.clone(), signer.clone()], vec![signer, garbage]] {
            let options = FlowOptions {
                signing_certs: &certificates,
                ..test_flow_options(Binding::Redirect, ParserType::SamlRequest, &sp)
            };
            assert!(
                matches!(
                    verify_detached(
                        Binding::Redirect,
                        ParserType::SamlRequest,
                        &request,
                        &options,
                        "<samlp:AuthnRequest/>",
                    ),
                    Err(SamlError::SignatureVerification {
                        reason: SignatureVerificationReason::BindingSignature,
                    })
                ),
                "unloadable leftover must not replace detached-invalid with Crypto"
            );
        }
        Ok(())
    }
}
