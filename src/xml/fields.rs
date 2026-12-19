use super::extract::ExtractorField;

pub(crate) const ISSUER: &str = "issuer";

pub(crate) mod request {
    pub(crate) const KEY: &str = "request";
    pub(crate) const ID: &str = "request.id";
    pub(crate) const ISSUE_INSTANT: &str = "request.issueInstant";
    pub(crate) const DESTINATION: &str = "request.destination";
    pub(crate) const ASSERTION_CONSUMER_SERVICE_URL: &str = "request.assertionConsumerServiceUrl";
    pub(crate) const PROTOCOL_BINDING: &str = "request.protocolBinding";
    pub(crate) const ASSERTION_CONSUMER_SERVICE_INDEX: &str =
        "request.assertionConsumerServiceIndex";
    pub(crate) const ATTRIBUTE_CONSUMING_SERVICE_INDEX: &str =
        "request.attributeConsumingServiceIndex";
    pub(crate) const FORCE_AUTHN: &str = "request.forceAuthn";
    pub(crate) const IS_PASSIVE: &str = "request.isPassive";
    pub(crate) const PROVIDER_NAME: &str = "request.providerName";
    pub(crate) const NOT_ON_OR_AFTER: &str = "request.notOnOrAfter";
}

pub(crate) mod response {
    pub(crate) const KEY: &str = "response";
    pub(crate) const ID: &str = "response.id";
    pub(crate) const ISSUE_INSTANT: &str = "response.issueInstant";
    pub(crate) const DESTINATION: &str = "response.destination";
    pub(crate) const IN_RESPONSE_TO: &str = "response.inResponseTo";
}

pub(crate) mod name_id {
    pub(crate) const VALUE: &str = "nameID";
    pub(crate) const FORMAT: &str = "nameIDFormat";
    pub(crate) const QUALIFIERS: &str = "nameIDQualifiers";
    pub(crate) const NAME_QUALIFIER: &str = "nameIDQualifiers.nameQualifier";
    pub(crate) const SP_NAME_QUALIFIER: &str = "nameIDQualifiers.spNameQualifier";
    pub(crate) const SP_PROVIDED_ID: &str = "nameIDQualifiers.spProvidedId";
}

pub(crate) mod authn_request {
    pub(crate) const SCOPING: &str = "scoping";
    pub(crate) const VERSION: &str = "version";
    pub(crate) const NAME_ID_POLICY: &str = "nameIDPolicy";
    pub(crate) const NAME_ID_POLICY_FORMAT: &str = "nameIDPolicy.format";
    pub(crate) const NAME_ID_POLICY_SP_NAME_QUALIFIER: &str = "nameIDPolicy.spNameQualifier";
    pub(crate) const NAME_ID_POLICY_ALLOW_CREATE: &str = "nameIDPolicy.allowCreate";
    pub(crate) const REQUESTED_SUBJECT: &str = "requestedSubject";
    pub(crate) const REQUESTED_NAME_ID: &str = "requestedNameId";
    pub(crate) const REQUESTED_NAME_ID_FORMAT: &str = "requestedNameIdFormat";
    pub(crate) const REQUESTED_NAME_QUALIFIER: &str = "requestedNameQualifier";
    pub(crate) const REQUESTED_SP_NAME_QUALIFIER: &str = "requestedSpNameQualifier";
    pub(crate) const REQUESTED_SP_PROVIDED_ID: &str = "requestedSpProvidedId";
    pub(crate) const REQUESTED_BASE_ID: &str = "requestedBaseId";
    pub(crate) const REQUESTED_ENCRYPTED_ID: &str = "requestedEncryptedId";
    pub(crate) const REQUESTED_SUBJECT_CONFIRMATION: &str = "requestedSubjectConfirmation";
    pub(crate) const REQUESTED_AUTHN_CONTEXT: &str = "requestedAuthnContext";
    pub(crate) const REQUESTED_AUTHN_CONTEXT_COMPARISON: &str = "requestedAuthnContextComparison";
    pub(crate) const AUTHN_CONTEXT_CLASS_REF: &str = "authnContextClassRef";
    pub(crate) const AUTHN_CONTEXT_DECL_REF: &str = "authnContextDeclRef";
}

pub(crate) mod login_response {
    pub(crate) const ASSERTION: &str = "assertion";
    pub(crate) const ASSERTION_ID: &str = "assertion.id";
    pub(crate) const ASSERTION_ISSUE_INSTANT: &str = "assertion.issueInstant";
    pub(crate) const ASSERTION_ISSUER: &str = "issuer";
    pub(crate) const CONDITIONS: &str = "conditions";
    pub(crate) const AUDIENCE: &str = "audience";
    pub(crate) const AUDIENCE_RESTRICTION: &str = "audienceRestriction";
    pub(crate) const ONE_TIME_USE: &str = "oneTimeUse";
    pub(crate) const SUBJECT_CONFIRMATION: &str = "subjectConfirmation";
    pub(crate) const SUBJECT: &str = "subject";
    pub(crate) const AUTHN_STATEMENTS: &str = "sessionIndex";
}

pub(crate) mod conditions {
    pub(crate) const NOT_BEFORE: &str = "notBefore";
    pub(crate) const NOT_ON_OR_AFTER: &str = "notOnOrAfter";
}

pub(crate) mod authn_statement {
    pub(crate) const AUTHN_INSTANT: &str = "authnInstant";
    pub(crate) const SESSION_NOT_ON_OR_AFTER: &str = "sessionNotOnOrAfter";
    pub(crate) const SESSION_INDEX: &str = "sessionIndex";
}

pub(crate) mod logout_request {
    pub(crate) const SESSION_INDEXES: &str = "sessionIndex";
}

const ID: (&str, &str) = ("ID", "id");
const ISSUE_INSTANT: (&str, &str) = ("IssueInstant", "issueInstant");
const DESTINATION: (&str, &str) = ("Destination", "destination");
const IN_RESPONSE_TO: (&str, &str) = ("InResponseTo", "inResponseTo");
const RESPONSE_ATTRIBUTES: &[(&str, &str)] = &[ID, ISSUE_INSTANT, DESTINATION, IN_RESPONSE_TO];
const NAME_ID_QUALIFIERS: &[(&str, &str)] = &[
    ("NameQualifier", "nameQualifier"),
    ("SPNameQualifier", "spNameQualifier"),
    ("SPProvidedID", "spProvidedId"),
];

pub(crate) const LOGIN_REQUEST_FIELDS: &[ExtractorField<'static>] = &[
    ExtractorField::new(request::KEY, &["AuthnRequest"]).attrs(&[
        ID,
        ISSUE_INSTANT,
        DESTINATION,
        ("AssertionConsumerServiceURL", "assertionConsumerServiceUrl"),
        ("ProtocolBinding", "protocolBinding"),
        (
            "AssertionConsumerServiceIndex",
            "assertionConsumerServiceIndex",
        ),
        (
            "AttributeConsumingServiceIndex",
            "attributeConsumingServiceIndex",
        ),
        ("ForceAuthn", "forceAuthn"),
        ("IsPassive", "isPassive"),
        ("ProviderName", "providerName"),
    ]),
    ExtractorField::new(authn_request::VERSION, &["AuthnRequest"]).attr("Version"),
    ExtractorField::new(authn_request::SCOPING, &["AuthnRequest", "Scoping"]),
    ExtractorField::new(ISSUER, &["AuthnRequest", "Issuer"]),
    ExtractorField::new(
        authn_request::NAME_ID_POLICY,
        &["AuthnRequest", "NameIDPolicy"],
    )
    .attrs(&[
        ("Format", "format"),
        ("SPNameQualifier", "spNameQualifier"),
        ("AllowCreate", "allowCreate"),
    ]),
    ExtractorField::new(
        authn_request::REQUESTED_SUBJECT,
        &["AuthnRequest", "Subject"],
    )
    .capture_source(),
    ExtractorField::new(
        authn_request::REQUESTED_NAME_ID,
        &["AuthnRequest", "Subject", "NameID"],
    ),
    ExtractorField::new(
        authn_request::REQUESTED_NAME_ID_FORMAT,
        &["AuthnRequest", "Subject", "NameID"],
    )
    .attr("Format"),
    ExtractorField::new(
        authn_request::REQUESTED_NAME_QUALIFIER,
        &["AuthnRequest", "Subject", "NameID"],
    )
    .attr("NameQualifier"),
    ExtractorField::new(
        authn_request::REQUESTED_SP_NAME_QUALIFIER,
        &["AuthnRequest", "Subject", "NameID"],
    )
    .attr("SPNameQualifier"),
    ExtractorField::new(
        authn_request::REQUESTED_SP_PROVIDED_ID,
        &["AuthnRequest", "Subject", "NameID"],
    )
    .attr("SPProvidedID"),
    ExtractorField::new(
        authn_request::REQUESTED_BASE_ID,
        &["AuthnRequest", "Subject", "BaseID"],
    )
    .capture_source(),
    ExtractorField::new(
        authn_request::REQUESTED_ENCRYPTED_ID,
        &["AuthnRequest", "Subject", "EncryptedID"],
    )
    .capture_source(),
    ExtractorField::new(
        authn_request::REQUESTED_SUBJECT_CONFIRMATION,
        &["AuthnRequest", "Subject", "SubjectConfirmation"],
    )
    .capture_source(),
    ExtractorField::new(
        authn_request::REQUESTED_AUTHN_CONTEXT,
        &["AuthnRequest", "RequestedAuthnContext"],
    )
    .capture_source(),
    ExtractorField::new(
        authn_request::REQUESTED_AUTHN_CONTEXT_COMPARISON,
        &["AuthnRequest", "RequestedAuthnContext"],
    )
    .attr("Comparison"),
    ExtractorField::new(
        authn_request::AUTHN_CONTEXT_CLASS_REF,
        &[
            "AuthnRequest",
            "RequestedAuthnContext",
            "AuthnContextClassRef",
        ],
    ),
    ExtractorField::new(
        authn_request::AUTHN_CONTEXT_DECL_REF,
        &[
            "AuthnRequest",
            "RequestedAuthnContext",
            "AuthnContextDeclRef",
        ],
    ),
];

pub(crate) const LOGIN_ERROR_RESPONSE_FIELDS: &[ExtractorField<'static>] =
    &[ExtractorField::new(response::KEY, &["Response"]).attrs(&[DESTINATION, IN_RESPONSE_TO])];

pub(crate) fn login_response_fields(assertion: &str) -> Vec<ExtractorField<'_>> {
    vec![
        ExtractorField::new(login_response::ASSERTION, &["Assertion"])
            .attrs(&[ID, ISSUE_INSTANT])
            .source_xml(assertion),
        ExtractorField::new(login_response::CONDITIONS, &["Assertion", "Conditions"])
            .attrs(&[("NotBefore", "notBefore"), ("NotOnOrAfter", "notOnOrAfter")])
            .source_xml(assertion),
        ExtractorField::new(response::KEY, &["Response"]).attrs(RESPONSE_ATTRIBUTES),
        ExtractorField::new(
            login_response::AUDIENCE,
            &["Assertion", "Conditions", "AudienceRestriction", "Audience"],
        )
        .source_xml(assertion),
        ExtractorField::new(
            login_response::AUDIENCE_RESTRICTION,
            &["Assertion", "Conditions", "AudienceRestriction"],
        )
        .capture_source()
        .source_xml(assertion),
        ExtractorField::new(
            login_response::ONE_TIME_USE,
            &["Assertion", "Conditions", "OneTimeUse"],
        )
        .source_xml(assertion),
        ExtractorField::new(login_response::ASSERTION_ISSUER, &["Assertion", "Issuer"])
            .source_xml(assertion),
        ExtractorField::new(name_id::VALUE, &["Assertion", "Subject", "NameID"])
            .source_xml(assertion),
        ExtractorField::new(name_id::FORMAT, &["Assertion", "Subject", "NameID"])
            .attr("Format")
            .source_xml(assertion),
        ExtractorField::new(name_id::QUALIFIERS, &["Assertion", "Subject", "NameID"])
            .attrs(NAME_ID_QUALIFIERS)
            .source_xml(assertion),
        ExtractorField::new(login_response::SUBJECT, &["Assertion", "Subject"])
            .capture_source()
            .source_xml(assertion),
        ExtractorField::new(
            login_response::SUBJECT_CONFIRMATION,
            &["Assertion", "Subject", "SubjectConfirmation"],
        )
        .capture_source()
        .source_xml(assertion),
        ExtractorField::new(
            login_response::AUTHN_STATEMENTS,
            &["Assertion", "AuthnStatement"],
        )
        .attrs(&[
            ("AuthnInstant", "authnInstant"),
            ("SessionNotOnOrAfter", "sessionNotOnOrAfter"),
            ("SessionIndex", "sessionIndex"),
        ])
        .source_xml(assertion),
    ]
}

pub(crate) const LOGOUT_REQUEST_FIELDS: &[ExtractorField<'static>] = &[
    ExtractorField::new(request::KEY, &["LogoutRequest"]).attrs(&[
        ID,
        ("Version", "version"),
        ISSUE_INSTANT,
        DESTINATION,
        ("NotOnOrAfter", "notOnOrAfter"),
    ]),
    ExtractorField::new(ISSUER, &["LogoutRequest", "Issuer"]),
    ExtractorField::new(name_id::VALUE, &["LogoutRequest", "NameID"]),
    ExtractorField::new(name_id::FORMAT, &["LogoutRequest", "NameID"]).attr("Format"),
    ExtractorField::new(name_id::QUALIFIERS, &["LogoutRequest", "NameID"])
        .attrs(NAME_ID_QUALIFIERS),
    ExtractorField::new(
        logout_request::SESSION_INDEXES,
        &["LogoutRequest", "SessionIndex"],
    ),
];

pub(crate) const MANAGE_NAME_ID_REQUEST_FIELDS: &[ExtractorField<'static>] = &[
    ExtractorField::new(request::KEY, &["ManageNameIDRequest"]).attrs(&[
        ID,
        ISSUE_INSTANT,
        DESTINATION,
    ]),
    ExtractorField::new(ISSUER, &["ManageNameIDRequest", "Issuer"]),
];

pub(crate) const MANAGE_NAME_ID_RESPONSE_FIELDS: &[ExtractorField<'static>] = &[
    ExtractorField::new(response::KEY, &["ManageNameIDResponse"]).attrs(RESPONSE_ATTRIBUTES),
    ExtractorField::new(ISSUER, &["ManageNameIDResponse", "Issuer"]),
];

pub(crate) const LOGOUT_RESPONSE_FIELDS: &[ExtractorField<'static>] = &[
    ExtractorField::new(response::KEY, &["LogoutResponse"]).attrs(RESPONSE_ATTRIBUTES),
    ExtractorField::new(ISSUER, &["LogoutResponse", "Issuer"]),
];
