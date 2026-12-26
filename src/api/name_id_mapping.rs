use super::{IdentityProvider, IdentityProviderPeer, ServiceProviderPeer};
use crate::constants::{name_id_format::PERSISTENT, namespace};
use crate::entity::{generate_id, issue_instant_at};
use crate::model::{is_name_id_format, validate_issued_name_id, RequestVersionMismatch};
use crate::name_id_management::LocalIdentityProvider;
use crate::soap::{read_soap_body, read_soap_status_response};
use crate::xml::any_uri::collapse_whitespace;
use crate::xml::dom::is_xml_whitespace_char;
use crate::xml::fragment::standalone_element;
use crate::xml::protocol_element::{
    at_most_one_child, issuer_format_is_entity, parse_saml_with_limits, SamlElement,
};
use crate::xml::status::read_status;
use crate::xml::write::{write_name_id, Prefixes, XmlWriter};
use crate::xml::OutboundNameIdQualifiers;
use crate::{
    EntityId, MessageId, ReplayKey, SamlError, SamlValidationContext, SoapChannel, SoapRequest,
    SoapResponse, SpDescriptor, Status, SubordinateStatusCode,
};

/// The authenticated requester, its persistent identifier and the selected target.
/// Debug output omits the persistent identifier.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct NameIdMappingRequest<'a> {
    /// The SP authenticated on the SOAP channel.
    pub requester: &'a EntityId,
    /// The persistent identifier the IdP shares with the requester.
    pub source_id: &'a str,
    /// The SP named by the request policy and selected by the application.
    pub target: &'a EntityId,
}

impl std::fmt::Debug for NameIdMappingRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NameIdMappingRequest")
            .field("requester", self.requester)
            .field("target", self.target)
            .finish_non_exhaustive()
    }
}

impl ServiceProviderPeer<'_> {
    /// Answer a SOAP mapping request from the selected SP.
    ///
    /// Select the requester authenticated on the channel. Configure the target
    /// separately from trusted metadata. Return its stored identifier only for
    /// an authorized mapping. See [`IdentityProvider::answer_name_id_mapping`]
    /// for the channel requirements and refusal rules.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`IdentityProvider::answer_name_id_mapping`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use saml_rs::{EndpointUrl, NameIdMappingRequest, SoapChannel};
    /// use std::time::Duration;
    /// # fn answer(idp: &saml_rs::IdentityProvider, requester: &saml_rs::SpDescriptor,
    /// # target: &saml_rs::SpDescriptor, envelope: &str, cache: &mut dyn saml_rs::ReplayCache,
    /// # channel: SoapChannel, resolve_mapping: impl FnOnce(NameIdMappingRequest<'_>) -> Option<String>)
    /// # -> Result<saml_rs::SoapResponse, saml_rs::SamlError> {
    /// let shop = idp.service_provider(requester);
    /// let validation = idp.validation_with_cache(cache)
    ///     .with_recipient_endpoint(EndpointUrl::try_new("https://idp.example.org/map")?)
    ///     .with_replay_retention(Duration::from_secs(300));
    /// shop.answer_name_id_mapping(target, envelope, channel, validation, resolve_mapping)
    /// # }
    /// ```
    pub fn answer_name_id_mapping(
        self,
        target: &SpDescriptor,
        envelope: &str,
        channel: SoapChannel,
        validation: SamlValidationContext<'_>,
        resolve_mapping: impl FnOnce(NameIdMappingRequest<'_>) -> Option<String>,
    ) -> Result<SoapResponse, SamlError> {
        self.idp.answer_name_id_mapping(
            self.sp,
            target,
            envelope,
            channel,
            validation,
            resolve_mapping,
        )
    }
}

impl IdentityProvider {
    /// Answer a SOAP `NameIDMappingRequest` for an existing persistent identifier.
    ///
    /// Send a plaintext `NameID` or an `EncryptedID` for this IdP. Configure
    /// [`crate::Credentials::with_decryption_credential`] for encrypted input.
    /// The IdP verifies any request signature and checks for replay before
    /// decryption. An unreadable source yields `InvalidNameIDPolicy` without
    /// a grant lookup. With a replay cache, the request ID stays stored.
    /// The source must name this IdP and the requester in both qualifiers.
    /// Both identifiers must be opaque and have no SP-provided alias.
    /// The request policy must name the target and the persistent format.
    ///
    /// Authenticate `requester` on a confidential, integrity-protected mutual
    /// channel. Supply the actual mapping URL with
    /// [`SamlValidationContext::with_recipient_endpoint`]. Select `target` from
    /// trusted metadata with one SP role. Only the target may hold the private
    /// key for its encryption certificates. Both descriptors must be valid at
    /// the validation instant and the target must remain valid at issuance.
    ///
    /// `resolve_mapping` receives the authenticated SP, its persistent identifier and
    /// the requested target SP. Return the same person's stored identifier at
    /// that target only when policy permits this correlation. The response
    /// carries it encrypted for the target. Return `None` for every other case,
    /// including an unknown subject. This produces `InvalidNameIDPolicy`
    /// without an identifier. Strict schema validators may reject that refusal
    /// because Core §3.8.2 requires an identifier even on error.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::SoapChannelProtection`] for insufficient transport
    /// protection. Also fails on invalid metadata, envelope, issuer, signature,
    /// destination, replay, invalid mapped value or unavailable encryption.
    /// Exceeding the decryption work budget returns [`SamlError::LimitExceeded`].
    /// [`SamlError::TimeWindowInvalid`] covers expired metadata and missing
    /// replay retention when a cache is required.
    pub fn answer_name_id_mapping(
        &self,
        requester: &SpDescriptor,
        target: &SpDescriptor,
        envelope: &str,
        channel: SoapChannel,
        mut validation: SamlValidationContext<'_>,
        resolve_mapping: impl FnOnce(NameIdMappingRequest<'_>) -> Option<String>,
    ) -> Result<SoapResponse, SamlError> {
        if channel != SoapChannel::mutually_authenticated_confidential() {
            return Err(SamlError::SoapChannelProtection);
        }
        let idp = self.local_identity_provider(self.now())?;
        requester.ensure_valid_at(validation.now())?;
        target.ensure_valid_at(validation.now().max(idp.issued_at))?;
        let from = requester.entity_id();
        let to = target.entity_id();
        if from == to {
            return Err(SamlError::Invalid(
                "mapping requires two distinct SPs".into(),
            ));
        }
        let endpoint = validation
            .recipient_endpoint()
            .ok_or_else(|| SamlError::Invalid("missing mapping endpoint".into()))?;
        let body = read_soap_body(envelope, idp.setting.xml_limits)?;
        crate::schema::validate(envelope, idp.setting.schema_validator)?;
        if body.local_name != "NameIDMappingRequest" || body.namespace != namespace::PROTOCOL {
            return Err(SamlError::ProtocolProfile(
                "expected a SOAP NameIDMappingRequest".into(),
            ));
        }
        let request = parse_saml_with_limits(&body.xml, idp.setting.xml_limits)?;
        let mut children = request.children.iter().peekable();
        let issuer = children
            .next_if(|e| e.is(namespace::ASSERTION, "Issuer"))
            .ok_or_else(|| SamlError::issuer_mismatch(from.as_str(), None))?;
        if issuer.text != from.as_str()
            || !issuer.children.is_empty()
            || !issuer_format_is_entity(issuer.attr("Format").map(collapse_whitespace).as_deref())
        {
            return Err(SamlError::issuer_mismatch(
                from.as_str(),
                Some(&issuer.text),
            ));
        }
        if let Some(destination) = request.attr("Destination")
            && collapse_whitespace(destination) != endpoint.as_str()
        {
            return Err(SamlError::destination_mismatch(
                endpoint.as_str(),
                Some(destination),
            ));
        }
        body.verify_signature_if_present(
            envelope,
            &request,
            requester
                .metadata()
                .as_metadata()
                .signing_key_certificates(),
            requester.provider().setting.hmac_secret.as_ref(),
            idp.setting.xml_signatures,
        )?;
        children.next_if(|e| e.is(namespace::DSIG, "Signature"));
        let id = MessageId::answerable("NameIDMappingRequest", request.required_attr("ID")?)?;
        let reply = |status, value| response(&idp, &id, target, status, value);
        if let Some(mismatch) =
            RequestVersionMismatch::for_request(&request.required_attr("Version")?)?
        {
            return reply(mismatch.status(), None);
        }
        request.required_issue_instant()?;
        let denied = || {
            reply(
                Status::responder()
                    .with_subordinate(SubordinateStatusCode::invalid_name_id_policy()),
                None,
            )
        };
        let (Some(source), Some(policy), None) =
            (children.next(), children.next(), children.next())
        else {
            return reply(Status::requester(), None);
        };
        if !(source.is(namespace::ASSERTION, "NameID")
            || source.is(namespace::ASSERTION, "EncryptedID")
            || source.is(namespace::ASSERTION, "BaseID"))
            || !policy.is(namespace::PROTOCOL, "NameIDPolicy")
            || !policy.children.is_empty()
            || !policy.text.chars().all(is_xml_whitespace_char)
            || policy
                .attr("AllowCreate")
                .is_some_and(|v| crate::xml::xs_boolean(Some(v)).is_none())
            || !request.text.chars().all(is_xml_whitespace_char)
        {
            return reply(Status::requester(), None);
        }
        let persistent =
            |source| persistent_pair(source, policy, idp.entity_id, from.as_str(), to.as_str());
        let encrypted = source.is(namespace::ASSERTION, "EncryptedID");
        if !encrypted && !persistent(source) {
            return denied();
        }
        validation.check_and_store_message_replay(ReplayKey::NameIdMappingRequest(id.clone()))?;
        #[cfg(crypto)]
        let decrypted;
        #[cfg(crypto)]
        let source = if encrypted {
            decrypted = match decrypt_source(&body.xml, idp.setting) {
                Ok(value) => value,
                Err(
                    error @ SamlError::LimitExceeded {
                        limit: crate::ResourceLimit::DecryptionWork,
                        ..
                    },
                ) => return Err(error),
                Err(_) => return denied(),
            };
            &decrypted
        } else {
            source
        };
        if encrypted && !persistent(source) {
            return denied();
        }
        match resolve_mapping(NameIdMappingRequest {
            requester: from,
            source_id: &source.text,
            target: to,
        }) {
            Some(value) => reply(Status::success(), Some(value)),
            None => denied(),
        }
    }
}

#[cfg(crypto)]
fn decrypt_source(
    xml: &str,
    setting: &crate::entity::EntitySetting,
) -> Result<SamlElement, SamlError> {
    use crate::crypto::enc::{decrypt_root_child, MAPPING_SOURCE};
    use crate::crypto::keys::load_decryption_keys;

    let keys = load_decryption_keys(&setting.decryption_keys)?;
    let xml = decrypt_root_child(
        xml,
        MAPPING_SOURCE,
        &keys,
        setting.into(),
        setting.xml_limits,
    )?;
    let mut request = parse_saml_with_limits(&xml, setting.xml_limits)?;
    crate::schema::validate(&xml, setting.schema_validator)?;
    std::mem::take(&mut request.children)
        .into_iter()
        .find(|child| child.is(namespace::ASSERTION, "NameID"))
        .ok_or_else(|| SamlError::ProtocolProfile("EncryptedID must carry one NameID".into()))
}

fn persistent_pair(
    source: &SamlElement,
    policy: &SamlElement,
    idp: &str,
    from: &str,
    to: &str,
) -> bool {
    source.is(namespace::ASSERTION, "NameID")
        && source.children.is_empty()
        && is_name_id_format(source.attr("Format"), PERSISTENT)
        && source.attr("NameQualifier") == Some(idp)
        && source.attr("SPNameQualifier") == Some(from)
        && source.attr("SPProvidedID").is_none()
        && !source.text.chars().all(is_xml_whitespace_char)
        && source.text.chars().count() <= 256
        && is_name_id_format(policy.attr("Format"), PERSISTENT)
        && policy.attr("SPNameQualifier") == Some(to)
}

fn response(
    idp: &LocalIdentityProvider<'_>,
    id: &MessageId,
    target: &SpDescriptor,
    status: Status,
    value: Option<String>,
) -> Result<SoapResponse, SamlError> {
    let prefixes = Prefixes::of(idp.setting)?;
    let root = prefixes.protocol("NameIDMappingResponse");
    let mut writer = XmlWriter::new();
    writer.start(
        &root,
        &[
            (&prefixes.xmlns_protocol(), namespace::PROTOCOL),
            (&prefixes.xmlns_assertion(), namespace::ASSERTION),
            ("ID", &generate_id()),
            ("Version", "2.0"),
            ("IssueInstant", &issue_instant_at(idp.issued_at)?),
            ("InResponseTo", id.as_str()),
        ],
    );
    writer.text_element(&prefixes.assertion("Issuer"), &[], idp.entity_id);
    writer.status(&prefixes, &status, None);
    let Some(value) = value else {
        writer.end(&root);
        return SoapResponse::try_new(&writer.finish());
    };
    let qualifiers = OutboundNameIdQualifiers {
        name_qualifier: Some(idp.entity_id),
        sp_name_qualifier: Some(target.entity_id().as_str()),
        sp_provided_id: None,
    };
    validate_issued_name_id(Some(PERSISTENT), &value, qualifiers)?;
    write_name_id(
        &mut writer,
        &prefixes.assertion("NameID"),
        Some(PERSISTENT),
        &value,
        qualifiers,
    );
    writer.end(&root);
    #[cfg(crypto)]
    {
        use crate::crypto::enc::{encrypt_root_children, EncryptionRecipient, MAPPED_NAME_ID};
        if target.roles().len() != 1 {
            return Err(SamlError::Invalid(
                "NameID mapping requires a single target SP role".into(),
            ));
        }
        let keys = target
            .metadata()
            .as_metadata()
            .role_encryption_descriptors(0);
        let encrypted = encrypt_root_children(
            &writer.finish(),
            &[MAPPED_NAME_ID],
            &EncryptionRecipient::from_setting(keys, idp.setting),
        )?;
        SoapResponse::try_new(&encrypted)
    }
    #[cfg(not(crypto))]
    Err(SamlError::Unsupported(
        "NameID mapping requires XML encryption".into(),
    ))
}

impl<'a> IdentityProviderPeer<'a> {
    /// Ask this IdP for an existing persistent identifier at another SP.
    ///
    /// Supply the opaque value this IdP issued to your SP. Use trusted IdP
    /// metadata and authenticate the selected IdP before sending the request.
    /// The SOAP channel must provide mutual authentication, confidentiality
    /// and integrity. Do not follow redirects or log the envelope.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use saml_rs::{EntityId, SoapChannel};
    /// # fn map(sp: &saml_rs::ServiceProvider, idp: &saml_rs::IdpDescriptor,
    /// # source_id: &str, post_over_mutual_tls: impl FnOnce(&saml_rs::SoapRequest)
    /// # -> Result<String, saml_rs::SamlError>) -> Result<String, saml_rs::SamlError> {
    /// let target = EntityId::try_new("https://carrier.example.org")?;
    /// let pending = sp.identity_provider(idp).start_name_id_mapping(source_id, &target)?;
    /// let response = post_over_mutual_tls(pending.request())?;
    /// pending.finish(&response, SoapChannel::mutually_authenticated_confidential())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Fails for an invalid identifier, the requesting SP as target, expired
    /// metadata, an invalid clock or no unique HTTPS SOAP mapping service.
    pub fn start_name_id_mapping(
        self,
        source_id: &str,
        target: &EntityId,
    ) -> Result<StartedNameIdMapping<'a>, SamlError> {
        let from = self.sp.config.entity_id();
        if from == target {
            return Err(SamlError::Invalid(
                "mapping requires two distinct SPs".into(),
            ));
        }
        let now = self.sp.now();
        self.idp.ensure_valid_at(now)?;
        let endpoint = self.idp.metadata().name_id_mapping_service()?;
        let qualifiers = OutboundNameIdQualifiers {
            name_qualifier: Some(self.idp.entity_id().as_str()),
            sp_name_qualifier: Some(from.as_str()),
            sp_provided_id: None,
        };
        validate_issued_name_id(Some(PERSISTENT), source_id, qualifiers)?;
        let prefixes = Prefixes::of(&self.sp.engine().setting)?;
        let root = prefixes.protocol("NameIDMappingRequest");
        let id = generate_id();
        let mut writer = XmlWriter::new();
        writer.start(
            &root,
            &[
                (&prefixes.xmlns_protocol(), namespace::PROTOCOL),
                (&prefixes.xmlns_assertion(), namespace::ASSERTION),
                ("ID", &id),
                ("Version", "2.0"),
                ("IssueInstant", &issue_instant_at(now)?),
                ("Destination", endpoint.as_str()),
            ],
        );
        writer.text_element(&prefixes.assertion("Issuer"), &[], from.as_str());
        write_name_id(
            &mut writer,
            &prefixes.assertion("NameID"),
            Some(PERSISTENT),
            source_id,
            qualifiers,
        );
        writer.empty(
            &prefixes.protocol("NameIDPolicy"),
            &[
                ("Format", PERSISTENT),
                ("SPNameQualifier", target.as_str()),
                ("AllowCreate", "false"),
            ],
        );
        writer.end(&root);
        Ok(StartedNameIdMapping {
            peer: self,
            id,
            request: SoapRequest::try_new(endpoint, &writer.finish())?,
        })
    }
}

/// One outstanding SOAP mapping request. Finishing consumes it even on failure.
#[must_use = "send the request and finish the SOAP exchange"]
pub struct StartedNameIdMapping<'a> {
    peer: IdentityProviderPeer<'a>,
    id: String,
    request: SoapRequest,
}

impl std::fmt::Debug for StartedNameIdMapping<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StartedNameIdMapping")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl StartedNameIdMapping<'_> {
    /// POST this request to its endpoint on the protected channel.
    pub fn request(&self) -> &SoapRequest {
        &self.request
    }

    /// Return standalone `EncryptedID` XML for the target SP.
    ///
    /// Attest the actual channel for this exchange. Only the target can
    /// decrypt and validate the identifier and its qualifiers.
    ///
    /// # Errors
    ///
    /// Returns [`SamlError::StatusNotSuccess`] for an authenticated refusal.
    /// A configured schema validator can reject a status-only refusal first.
    /// Also rejects insufficient channel protection, expired metadata, a wrong
    /// issuer or request ID, an invalid signature or an unsupported response.
    pub fn finish(self, envelope: &str, channel: SoapChannel) -> Result<String, SamlError> {
        if channel != SoapChannel::mutually_authenticated_confidential() {
            return Err(SamlError::SoapChannelProtection);
        }
        let idp = self.peer.idp;
        idp.ensure_valid_at(self.peer.sp.now())?;
        let setting = &self.peer.sp.engine().setting;
        let (body, response) = read_soap_status_response(
            envelope,
            setting.xml_limits,
            setting.schema_validator,
            "NameIDMappingResponse",
            "expected a SOAP NameIDMappingResponse",
            &self.id,
        )?;
        let expected = idp.entity_id().as_str();
        let mut children = response.children.iter().peekable();
        let issuer = children
            .next_if(|e| e.is(namespace::ASSERTION, "Issuer"))
            .ok_or_else(|| SamlError::issuer_mismatch(expected, None))?;
        if issuer.text != expected
            || !issuer.children.is_empty()
            || !issuer_format_is_entity(issuer.attr("Format").map(collapse_whitespace).as_deref())
        {
            return Err(SamlError::issuer_mismatch(expected, Some(&issuer.text)));
        }
        if response.attr("Destination").is_some() {
            return Err(SamlError::ProtocolProfile(
                "no receiving URL for a synchronous mapping response".into(),
            ));
        }
        body.verify_signature_if_present(
            envelope,
            &response,
            idp.metadata().as_metadata().signing_key_certificates(),
            idp.provider().setting.hmac_secret.as_ref(),
            setting.xml_signatures,
        )?;
        children.next_if(|e| e.is(namespace::DSIG, "Signature"));
        if children
            .next_if(|e| e.is(namespace::PROTOCOL, "Status"))
            .is_none()
            || !response.text.chars().all(is_xml_whitespace_char)
        {
            return Err(SamlError::ProtocolProfile("expected mapping status".into()));
        }
        read_status(&body.xml, setting.xml_limits)?.require_success()?;
        let encrypted = children
            .next_if(|e| e.is(namespace::ASSERTION, "EncryptedID"))
            .ok_or_else(|| SamlError::ProtocolProfile("expected an encrypted mapping".into()))?;
        if children.next().is_some() || !has_inline_ciphertext(encrypted)? {
            return Err(SamlError::ProtocolProfile(
                "invalid encrypted mapping".into(),
            ));
        }
        standalone_element(&body.xml, encrypted.start, encrypted.end)
    }
}

fn has_inline_ciphertext(encrypted: &SamlElement) -> Result<bool, SamlError> {
    const ENC: &str = "http://www.w3.org/2001/04/xmlenc#";
    let [data, keys @ ..] = encrypted.children.as_slice() else {
        return Ok(false);
    };
    if !encrypted.text.chars().all(is_xml_whitespace_char)
        || !data.is(ENC, "EncryptedData")
        || data.attr("Type").is_some_and(|value| {
            collapse_whitespace(value) != "http://www.w3.org/2001/04/xmlenc#Element"
        })
        || !keys.iter().all(|key| key.is(ENC, "EncryptedKey"))
        || encrypted
            .descendants()
            .any(|e| e.is(ENC, "CipherReference"))
    {
        return Ok(false);
    }
    let Some(cipher) = at_most_one_child(data, ENC, "CipherData")? else {
        return Ok(false);
    };
    let [value] = cipher.children.as_slice() else {
        return Ok(false);
    };
    Ok(value.is(ENC, "CipherValue")
        && value.children.is_empty()
        && crate::binding::decode_base64(&value.text).is_ok_and(|bytes| !bytes.is_empty()))
}
