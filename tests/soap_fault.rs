use saml_rs::{ReceivedSoapFaultCode, SamlError, SoapBodyElement, SoapFaultCode};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn read(fields: &str) -> Result<Option<ReceivedSoapFaultCode>, SamlError> {
    SoapBodyElement::from_envelope(&format!(
        r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" xmlns:v="urn:vendor">
        <s:Body><s:Fault>{fields}</s:Fault></s:Body></s:Envelope>"#
    ))?
    .fault_code()
}

#[test]
fn soap_fault_codes_use_the_bindings_on_faultcode() -> TestResult {
    for (name, code) in [
        ("Client", SoapFaultCode::Client),
        ("Server", SoapFaultCode::Server),
        ("MustUnderstand", SoapFaultCode::MustUnderstand),
        ("VersionMismatch", SoapFaultCode::VersionMismatch),
    ] {
        assert_eq!(
            read(&format!(
                r#"<faultcode> s:{name} </faultcode><faultstring xml:lang="en">Failed</faultstring><faultactor>urn:actor</faultactor><detail><v:error/></detail>"#
            ))?,
            Some(ReceivedSoapFaultCode::Standard(code))
        );
    }
    for (value, namespace, local_name) in [
        ("v:Client", "urn:vendor", "Client"),
        (
            "s:Server.Busy",
            "http://schemas.xmlsoap.org/soap/envelope/",
            "Server.Busy",
        ),
        ("Client", "", "Client"),
    ] {
        assert!(
            matches!(read(&format!("<faultcode>{value}</faultcode><faultstring/>"))?, Some(ReceivedSoapFaultCode::Extension { namespace: ns, local_name: name, .. }) if ns == namespace && name == local_name)
        );
    }
    assert_eq!(
        read(
            r#"<faultcode xmlns:v="http://schemas.xmlsoap.org/soap/&#101;nvelope/">v:Cl&#105;ent</faultcode><faultstring/>"#
        )?,
        Some(ReceivedSoapFaultCode::Standard(SoapFaultCode::Client))
    );
    Ok(())
}

#[test]
fn malformed_soap_faults_are_errors() {
    assert!(matches!(
        read("<faultcode>1:Client</faultcode><faultstring/>"),
        Err(SamlError::Xml { message, .. }) if message == "invalid SOAP faultcode QName"
    ));
    for fields in [
        "<faultstring/>",
        "<faultcode>s:Server</faultcode><faultstring/><v:extra/>",
        "<faultcode>s:Server</faultcode><faultstring/><detail/><faultactor/>",
        "<faultcode>s:Client</faultcode>",
        "<faultcode>x:Client</faultcode><faultstring/>",
        "<faultcode>xmlns:Client</faultcode><faultstring/>",
        "<faultcode>s:a:b</faultcode><faultstring/>",
        "<faultcode>1</faultcode><faultstring/>",
        "<faultcode>s:Cli<x/>ent</faultcode><faultstring/>",
        "<faultcode>s:Client</faultcode><faultstring><x/></faultstring>",
        "<faultcode>s:Client</faultcode><faultcode>s:Server</faultcode><faultstring/>",
        "<s:faultcode>s:Client</s:faultcode><faultstring/>",
        "<faultcode>s:Client</faultcode><faultstring/><faultstring/>",
    ] {
        assert!(
            matches!(read(fields), Err(SamlError::Xml { .. })),
            "{fields}"
        );
    }
}

#[test]
fn only_a_soap_fault_has_a_code() -> TestResult {
    for name in [
        "Fault",
        "LogoutResponse",
        "ManageNameIDResponse",
        "ArtifactResponse",
    ] {
        let body = SoapBodyElement::from_envelope(&format!(
            r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>
            <p:{name} xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol"><s:Fault/></p:{name}>
            </s:Body></s:Envelope>"#
        ))?;
        assert_eq!(body.fault_code()?, None);
    }
    Ok(())
}

#[test]
fn inherited_namespaces_do_not_use_the_fault_attribute_budget() -> TestResult {
    let mut declarations = String::new();
    for index in 1..saml_rs::XmlLimits::default().max_attributes_per_element {
        use std::fmt::Write;
        write!(declarations, r#" xmlns:n{index}="urn:{index}""#)?;
    }
    let body = SoapBodyElement::from_envelope(&format!(
        r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"{declarations}>
        <s:Body><s:Fault xmlns:xml="http://www.w3.org/XML/1998/namespace">
        <faultcode>s:Client</faultcode><faultstring/>
        </s:Fault></s:Body></s:Envelope>"#
    ))?;
    assert_eq!(
        body.fault_code()?,
        Some(ReceivedSoapFaultCode::Standard(SoapFaultCode::Client))
    );
    Ok(())
}
