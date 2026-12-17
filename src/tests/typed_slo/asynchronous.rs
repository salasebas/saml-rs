use super::*;
use saml_rs::xml::dom::parse_qualified_document;
use saml_rs::{
    CertificatePem, IdentifierEncryptionPolicy, IdpLogoutAction, LogoutRequestRefusalReason,
    PrivateKeyPem, X509Credential,
};

const ASYNC_NAMESPACE: &str = "urn:oasis:names:tc:SAML:2.0:protocol:ext:async-slo";

#[test]
fn async_slo_routes_a_signed_sp_request_to_local_completion(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let subject = qualified_subject()?;
    let provider = sp.identity_provider(&idp_descriptor);
    let app = idp.service_provider(&sp_descriptor);
    let state = RelayState::try_new("local-logout")?;
    let reason = "urn:oasis:names:tc:SAML:2.0:logout:user";
    let logout = || {
        provider
            .async_logout(&subject)
            .reason(reason)
            .relay_state(state.clone())
    };
    for (binding, outbound, children) in [
        (
            LogoutBinding::Redirect,
            logout().redirect()?,
            &["Issuer", "Extensions", "NameID", "SessionIndex"][..],
        ),
        (
            LogoutBinding::SimpleSign,
            logout().simple_sign()?,
            &["Issuer", "Extensions", "NameID", "SessionIndex"][..],
        ),
        (
            LogoutBinding::Post,
            logout().post()?,
            &[
                "Issuer",
                "Signature",
                "Extensions",
                "NameID",
                "SessionIndex",
            ][..],
        ),
    ] {
        let ordinary = sp.start_slo(&idp_descriptor, &subject, start_slo_for_binding(binding))?;
        let ordinary_xml = outbound_xml(&ordinary.outbound, "SAMLRequest")?;
        let ordinary_root = parse_document(&ordinary_xml, Default::default())?.root;
        assert!(ordinary_root.child_named("Extensions").is_none());
        let IdpLogoutAction::Respond(request) = app
            .receive_logout_with_async(validation())
            .inbound(logout_request_input(&ordinary.outbound, binding)?)?
        else {
            return Err(format!("ordinary {binding:?} logout requires a response").into());
        };
        let response = idp.respond_slo(
            &sp_descriptor,
            &request,
            &Status::success(),
            respond_slo_for_binding(binding),
        )?;
        sp.finish_slo(
            &idp_descriptor,
            &ordinary.pending,
            logout_response_input(&response, binding)?,
            validation(),
        )?;

        let xml = outbound_xml(&outbound, "SAMLRequest")?;
        let root = parse_qualified_document(&xml, Default::default())?;
        assert_eq!(
            root.children
                .iter()
                .map(|node| node.local_name.as_str())
                .collect::<Vec<_>>(),
            children,
        );
        let extensions = root
            .children
            .iter()
            .find(|node| node.local_name == "Extensions")
            .ok_or("missing Extensions")?;
        assert_eq!(
            &*extensions.namespace,
            "urn:oasis:names:tc:SAML:2.0:protocol"
        );
        let [marker] = extensions.children.as_slice() else {
            return Err("expected one direct Extensions child".into());
        };
        assert_eq!(marker.local_name, "Asynchronous");
        assert_eq!(&*marker.namespace, ASYNC_NAMESPACE);
        assert!(marker.attrs.is_empty() && marker.children.is_empty() && marker.text.is_empty());

        let ordinary_receipt = idp.receive_slo(
            &sp_descriptor,
            logout_request_input(&outbound, binding)?,
            validation(),
        )?;
        assert_eq!(ordinary_receipt.message().id(), outbound.id());
        assert_eq!(ordinary_receipt.relay_state(), Some(&state));

        let mut cache = RecordingReplayCache::default();
        let receive = app.receive_logout_with_async(validation_with_cache(&mut cache));
        let action = match binding {
            LogoutBinding::Redirect => {
                let url = Url::parse(outbound.redirect_url()?)?;
                receive.redirect(url.query().ok_or("missing logout query")?)
            }
            LogoutBinding::Post => receive.post(post_fields(&outbound)?),
            LogoutBinding::SimpleSign => receive.simple_sign(post_fields(&outbound)?),
            LogoutBinding::Soap => return Err("unexpected SOAP binding".into()),
        }?;
        let IdpLogoutAction::CompleteLocally(request) = action else {
            return Err(format!("asynchronous {binding:?} logout must finish locally").into());
        };
        assert_eq!(request.id(), outbound.id());
        assert_eq!(request.reason(), Some(reason));
        assert_eq!(request.issuer().as_str(), SP_ENTITY_ID);
        assert_eq!(request.name_id(), Some(subject.name_id()));
        assert_eq!(request.session_indexes(), subject.session_indexes());
        assert!(matches!(
            idp.receive_slo_with_async(
                &sp_descriptor,
                logout_request_input(&outbound, binding)?,
                validation_with_cache(&mut cache),
            ),
            Err(SamlError::ReplayDetected { .. })
        ));
    }
    Ok(())
}

#[test]
fn async_logout_requires_an_encryption_key_when_requested() -> Result<(), Box<dyn std::error::Error>>
{
    let (sp, idp) = facades()?;
    let (_, idp_descriptor) = descriptors(&sp, &idp)?;
    let result = sp
        .identity_provider(&idp_descriptor)
        .async_logout(&subject()?)
        .identifier_encryption(IdentifierEncryptionPolicy::EncryptIdentifiers)
        .post();
    assert!(
        matches!(result, Err(SamlError::MissingMetadata(what)) if what == "encryption certificate")
    );
    Ok(())
}

#[test]
fn a_misplaced_marker_keeps_the_response_path() -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, _) = descriptors(&sp, &idp)?;
    let binding = LogoutBinding::Post;
    let xml = logout_request_xml("_extension", SP_ENTITY_ID, Some(IDP_SLO_POST));
    let marker = format!(r#"<Asynchronous xmlns="{ASYNC_NAMESPACE}"/>"#);
    let protocol_extensions = |child: &str| format!("<samlp:Extensions>{child}</samlp:Extensions>");
    for extension in [
        protocol_extensions(r#"<Asynchronous xmlns="urn:example:unrelated"/>"#),
        protocol_extensions(&format!(
            r#"<wrapper xmlns="urn:example:unrelated">{marker}</wrapper>"#
        )),
        format!(
            r#"<other:Extensions xmlns:other="urn:example:unrelated">{marker}</other:Extensions>"#
        ),
        marker,
    ] {
        let xml = xml.replacen("<saml:NameID>", &format!("{extension}<saml:NameID>"), 1);
        let action = idp.receive_slo_with_async(
            &sp_descriptor,
            signed_logout_request_input(&xml, binding)?,
            validation(),
        )?;
        assert!(matches!(action, IdpLogoutAction::Respond(_)), "{extension}");
    }
    Ok(())
}

#[test]
fn a_marker_selects_local_completion_whatever_attributes_and_content_it_carries(
) -> Result<(), Box<dyn std::error::Error>> {
    const XSI: &str = "http://www.w3.org/2001/XMLSchema-instance";
    let (sp, idp) = facades()?;
    let (sp_descriptor, _) = descriptors(&sp, &idp)?;
    let binding = LogoutBinding::Post;
    let xml = logout_request_xml("_hinted", SP_ENTITY_ID, Some(IDP_SLO_POST));
    let prefixed = |attributes: &str| {
        format!(
            r#"<aslo:Asynchronous xmlns:aslo="{ASYNC_NAMESPACE}" xmlns:xsi="{XSI}" {attributes}/>"#
        )
    };
    let unprefixed = |attributes: &str| {
        format!(r#"<Asynchronous xmlns="{ASYNC_NAMESPACE}" xmlns:xsi="{XSI}" {attributes}/>"#)
    };
    let receive = |marker: &str| -> Result<_, Box<dyn std::error::Error>> {
        let extensions = format!(
            r#"<samlp:Extensions xmlns:inherited="{ASYNC_NAMESPACE}">{marker}</samlp:Extensions>"#
        );
        let xml = xml.replacen("<saml:NameID>", &format!("{extensions}<saml:NameID>"), 1);
        Ok(idp.receive_slo_with_async(
            &sp_descriptor,
            signed_logout_request_input(&xml, binding)?,
            validation(),
        )?)
    };
    for marker in [
        prefixed(
            r#"xsi:schemaLocation="urn:oasis:names:tc:SAML:2.0:protocol:ext:async-slo saml-async-slo-v1.0.xsd""#,
        ),
        prefixed(r#"xsi:noNamespaceSchemaLocation="extension.xsd""#),
        prefixed(r#"xsi:type="aslo:AsynchronousType""#),
        prefixed(r#"xsi:type=" aslo:AsynchronousType ""#),
        unprefixed(r#"xsi:type="AsynchronousType""#),
        format!(
            r#"<flag:Asynchronous xmlns:flag="{ASYNC_NAMESPACE}" xmlns:xsi="{XSI}" xsi:type="flag:AsynchronousType"/>"#
        ),
        prefixed(r#"xsi:type="inherited:AsynchronousType""#),
        prefixed(&format!(
            r#"xmlns:own="{ASYNC_NAMESPACE}" xsi:type="own:AsynchronousType""#
        )),
        prefixed(&format!(
            r#"xmlns="{ASYNC_NAMESPACE}" xsi:type="AsynchronousType""#
        )),
        prefixed(r#"xsi:type="aslo:OtherType""#),
        prefixed(r#"xmlns:xs="http://www.w3.org/2001/XMLSchema" xsi:type="xs:string""#),
        prefixed(r#"xsi:type="AsynchronousType""#),
        prefixed(r#"xmlns:other="urn:example:unrelated" xsi:type="other:AsynchronousType""#),
        unprefixed(r#"xsi:type="aslo:AsynchronousType""#),
        prefixed(r#"xsi:nil="true""#),
        prefixed(r#"xsi:other="value""#),
        prefixed(r#"xsi:noNamespaceSchemaLocation="extension.xsd" value="true""#),
        prefixed(r#"xmlns:other="urn:example:unrelated" other:schemaLocation="extension.xsd""#),
        format!("<Asynchronous xmlns=\"{ASYNC_NAMESPACE}\">\n    </Asynchronous>"),
        format!(r#"<Asynchronous xmlns="{ASYNC_NAMESPACE}">true</Asynchronous>"#),
        format!(r#"<Asynchronous xmlns="{ASYNC_NAMESPACE}"><child/></Asynchronous>"#),
    ] {
        assert!(
            matches!(receive(&marker)?, IdpLogoutAction::CompleteLocally(_)),
            "{marker}"
        );
    }
    Ok(())
}

#[test]
fn async_slo_requires_authentication_and_refuses_newer_or_malformed_requests_locally(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, _) = descriptors(&sp, &idp)?;
    let defects = [
        (r#"Version="2.0""#, r#"Version="2.1""#),
        (r#" IssueInstant="2000-01-01T00:00:00Z""#, ""),
    ];
    for (binding, (valid, defect)) in UNSIGNED_BINDINGS
        .into_iter()
        .flat_map(|binding| defects.map(|defect| (binding, defect)))
    {
        let ordinary = logout_request_xml(
            "_asynchronous",
            SP_ENTITY_ID,
            Some(LocalSloRole::Idp.endpoint(binding)),
        )
        .replacen(valid, defect, 1);
        let asynchronous = ordinary.replacen(
            "<saml:NameID>",
            &format!(
                r#"<samlp:Extensions><flag:Asynchronous xmlns:flag="{ASYNC_NAMESPACE}"/></samlp:Extensions><saml:NameID>"#
            ),
            1,
        );
        let receive = |input| idp.receive_slo_with_async(&sp_descriptor, input, validation());
        assert!(matches!(
            receive(unsigned_logout_request_input(&asynchronous, binding)?),
            Err(SamlError::SignatureMissing)
        ));
        let result = receive(signed_logout_request_input(&asynchronous, binding)?);
        assert!(
            matches!(result, Err(SamlError::ProtocolProfile(_))),
            "{result:?}"
        );
        assert!(matches!(
            receive(signed_logout_request_input(&ordinary, binding)?),
            Err(SamlError::LogoutRequestRefused { .. })
        ));
        assert!(matches!(
            idp.receive_slo(
                &sp_descriptor,
                signed_logout_request_input(&asynchronous, binding)?,
                validation(),
            ),
            Err(SamlError::LogoutRequestRefused { .. })
        ));
    }
    Ok(())
}

#[test]
fn an_expired_asynchronous_request_returns_a_local_error() -> Result<(), Box<dyn std::error::Error>>
{
    let (sp, idp) = facades()?;
    let (sp_descriptor, _) = descriptors(&sp, &idp)?;
    for binding in ALL_LOGOUT_BINDINGS {
        let ordinary = logout_request_with_expiration(
            LocalSloRole::Idp.endpoint(binding),
            "2000-01-01T00:00:00Z",
        );
        let asynchronous = ordinary.replacen(
            "<saml:NameID>",
            &format!(
                r#"<samlp:Extensions><flag:Asynchronous xmlns:flag="{ASYNC_NAMESPACE}"/></samlp:Extensions><saml:NameID>"#
            ),
            1,
        );
        let receive = |xml: &str| {
            idp.receive_slo_with_async(
                &sp_descriptor,
                signed_logout_request_input(xml, binding)?,
                validation(),
            )
        };
        let result = receive(&asynchronous);
        assert!(
            matches!(
                result,
                Err(SamlError::TimeWindowInvalid {
                    field: TimeWindowField::LogoutRequestNotOnOrAfter
                })
            ),
            "{binding:?}: {result:?}"
        );
        let result = receive(&ordinary);
        assert!(
            matches!(&result, Err(SamlError::LogoutRequestRefused { refusal })
                if refusal.reason() == LogoutRequestRefusalReason::Expired),
            "{binding:?}: {result:?}"
        );
    }
    Ok(())
}

#[test]
fn async_slo_keeps_soap_on_the_ordinary_path() -> Result<(), Box<dyn std::error::Error>> {
    let (sp, idp) = facades()?;
    let (sp_descriptor, idp_descriptor) = descriptors(&sp, &idp)?;
    let binding = LogoutBinding::Soap;
    assert!(matches!(
        sp.async_slo_support(&idp_descriptor, &StartSlo::soap()),
        Err(SamlError::UnsupportedBinding {
            binding: Binding::Soap
        })
    ));
    let result = sp.start_async_slo(&idp_descriptor, &subject()?, start_slo_for_binding(binding));
    assert!(matches!(
        result,
        Err(SamlError::UnsupportedBinding { binding: actual, .. }) if actual == binding.into()
    ));

    let xml = logout_request_xml(
        "_ordinary_binding",
        SP_ENTITY_ID,
        Some(LocalSloRole::Idp.endpoint(binding)),
    )
    .replacen(
        "<saml:NameID>",
        &format!(
            r#"<samlp:Extensions><Asynchronous xmlns="{ASYNC_NAMESPACE}"/></samlp:Extensions><saml:NameID>"#
        ),
        1,
    );
    let action = idp
        .service_provider(&sp_descriptor)
        .receive_logout_with_async(validation())
        .inbound(signed_logout_request_input(&xml, binding)?)?;
    assert!(matches!(action, IdpLogoutAction::Respond(_)), "{binding:?}");
    Ok(())
}

#[test]
fn async_slo_refuses_a_malformed_encrypted_id_locally() -> Result<(), Box<dyn std::error::Error>> {
    let sp = ServiceProvider::new(sp_config()?);
    let idp = IdentityProvider::new(
        idp_config_builder(signed_authn_request_idp_validation())?
            .credentials(
                signing_credentials().with_decryption_credential(X509Credential::new(
                    CertificatePem::new(CERT),
                    PrivateKeyPem::new(PRIVKEY),
                )),
            )
            .build()?,
    );
    let (sp_descriptor, _) = descriptors(&sp, &idp)?;
    let encrypted_data = r#"<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"><xenc:CipherData><xenc:CipherValue>AA==</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>"#;
    for binding in ALL_LOGOUT_BINDINGS {
        let ordinary = logout_request_xml(
            "_asynchronous",
            SP_ENTITY_ID,
            Some(LocalSloRole::Idp.endpoint(binding)),
        )
        .replacen(
            "<saml:NameID>alice@example.com</saml:NameID>",
            &format!("<saml:EncryptedID>{encrypted_data}{encrypted_data}</saml:EncryptedID>"),
            1,
        );
        let asynchronous = ordinary.replacen(
            "<saml:EncryptedID>",
            &format!(
                r#"<samlp:Extensions><flag:Asynchronous xmlns:flag="{ASYNC_NAMESPACE}"/></samlp:Extensions><saml:EncryptedID>"#
            ),
            1,
        );
        let receive = |input| idp.receive_slo_with_async(&sp_descriptor, input, validation());
        let result = receive(signed_logout_request_input(&asynchronous, binding)?);
        assert!(
            matches!(result, Err(SamlError::ProtocolProfile(_))),
            "{binding:?}: {result:?}"
        );
        let result = receive(signed_logout_request_input(&ordinary, binding)?);
        assert!(
            matches!(
                &result,
                Err(SamlError::LogoutRequestRefused { refusal, .. })
                    if refusal.reason() == LogoutRequestRefusalReason::MalformedRequest
            ),
            "{binding:?}: {result:?}"
        );
    }
    Ok(())
}

#[test]
fn async_slo_support_follows_the_selected_request_endpoint(
) -> Result<(), Box<dyn std::error::Error>> {
    let (sp, _) = facades()?;
    let xml = format!(
        r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:a="{ASYNC_NAMESPACE}" entityID="{IDP_ENTITY_ID}">
      <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
        <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="http://idp/first" ResponseLocation="https://idp/response" a:supportsAsynchronous="false"/>
        <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp/request" a:supportsAsynchronous=" 1 "/>
        <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="http://idp/post" a:supportsAsynchronous="0"/>
        <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST-SimpleSign" Location="https://idp/simple" supportsAsynchronous="true"/>
      </IDPSSODescriptor>
    </EntityDescriptor>"#
    );
    let parse = |xml: &str| {
        IdpDescriptor::from_metadata_xml(
            EntityId::try_new(IDP_ENTITY_ID)?,
            xml,
            MetadataTrustPolicy::Unverified,
        )
    };
    let idp = parse(&xml)?;
    let provider = sp.identity_provider(&idp);
    assert_eq!(provider.async_logout_support().redirect()?, Some(true));
    assert_eq!(provider.async_logout_support().post()?, Some(false));
    assert_eq!(provider.async_logout_support().simple_sign()?, None);
    let outbound = provider
        .async_logout(&subject()?)
        .require_https()
        .redirect()?;
    assert!(outbound.redirect_url()?.starts_with("https://idp/request?"));
    assert!(matches!(
        provider.async_logout_support().require_https().post(),
        Err(SamlError::ProtocolProfile(_))
    ));
    assert!(matches!(
        provider.async_logout(&subject()?).require_https().post(),
        Err(SamlError::ProtocolProfile(_))
    ));
    let invalid = parse(&xml.replace(" 1 ", "yes"))?;
    assert!(matches!(
        sp.async_slo_support(&invalid, &StartSlo::redirect()),
        Err(SamlError::Invalid(_))
    ));
    sp.start_async_slo(&invalid, &subject()?, StartSlo::redirect())?;
    Ok(())
}
