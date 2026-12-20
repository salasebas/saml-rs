export const pages = {
	'approved-errata.md': {
		title: 'Approved Errata 05 by correction',
		description: 'The affected roles, bindings, implementation limits and tests for each approved SAML correction.',
	},
	'artifact-resolution.md': {
		title: 'Artifact resolution',
		description:
			'Rules for issuing, resolving, and answering artifacts over SOAP, including how the SP can sign an artifact resolution request.',
	},
	'attribute-query.md': {
		title: 'Attribute query',
		description: 'Request named attributes from an authority over SOAP after login.',
	},
	'assertion-uri.md': {
		title: 'Assertion retrieval by URI',
		description:
			'How the IdP returns a signed login assertion to the authenticated service provider that received it.',
	},
	'browser-bindings.md': {
		title: 'Browser bindings',
		description:
			'Rules that every HTTP-Redirect, HTTP-POST, and HTTP-POST-SimpleSign exchange shares: `RelayState`, base64, DEFLATE, the detached signature input, and cache headers, with the HTTP duties of the application.',
	},
	'common-message-fields.md': {
		title: 'Common message fields',
		description:
			'Which optional fields shared by every SAML request and response the typed messages write and read: `Consent`, `StatusDetail`, status code depth, and `Extensions`.',
	},
	'ecp.md': {
		title: 'Enhanced Client/Proxy SSO',
		description: 'How the service provider and identity provider exchange login messages through an enhanced client over PAOS and SOAP.',
	},
	'identifiers.md': {
		title: 'SAML-defined identifiers',
		description:
			'Attribute name formats on `SsoAssertion::attributes`, persistent and transient `NameId` constructors, and IDs for generated messages and assertions.',
	},
	'request-initiation.md': {
		title: 'Service Provider Request Initiation',
		description:
			'Publish a sign-in endpoint and start SSO with the identity provider selected in a GET request.',
	},
	'identity-provider-discovery.md': {
		title: 'Identity Provider Discovery',
		description:
			'The identity provider builds the common domain cookie. The service provider can suggest a trusted provider or use an external chooser.',
	},
	'idp-sp-operational-modes.md': {
		title: 'IdP and SP operational modes',
		description:
			'Each Conformance operational mode, the Table 2 feature matrix with the status of each feature at the identity provider and the service provider, what blocks each mode, and the exchanges not implemented.',
	},
	'metadata-and-replay.md': {
		title: 'Metadata and replay',
		description:
			'How callers select metadata trust and replay storage for the typed browser flows.',
	},
	'name-id-management.md': {
		title: 'Name identifier management',
		description:
			'Rules for typed name identifier management over SOAP at the identity provider and over HTTP-Redirect at the identity provider and the service provider.',
	},
	'name-id-mapping.md': {
		title: 'Name identifier mapping',
		description: 'How an identity provider authorizes and encrypts a persistent identifier for another service provider over SOAP.',
	},
	'single-logout.md': {
		title: 'Logout',
		description:
			'How the service provider and identity provider send and authenticate logout requests and responses over browser bindings and SOAP.',
	},
	'web-browser-sso-acceptance.md': {
		title: 'SSO acceptance',
		description:
			'Inbound Web Browser SSO rules for the SP and IdP, including how an SP selects a trusted IdP for unsolicited HTTP-POST.',
	},
	'web-browser-sso-artifact.md': {
		title: 'HTTP-Artifact response',
		description:
			'Rules for a typed Web Browser SSO response delivered as an HTTP-Artifact: respond_sso_artifact, initiate_sso_artifact, and finish_sso with Inbound::artifact.',
	},
	'web-browser-sso-generation.md': {
		title: 'SSO generation',
		description:
			'Producer rules for typed Web Browser SSO generation: service-provider `start_sso`, and identity-provider `respond_sso` and `initiate_sso`.',
	},
	'xml-input.md': {
		title: 'XML input limits and encoding',
		description:
			'The default `XmlLimits` for received XML, with the reason for each limit, the XML declaration check, line ends and attribute-value whitespace, and the character encoding the crate reads.',
	},
	'xml-schema-validation.md': {
		title: 'XML schema validation',
		description:
			'Scope of optional schema validation for received protocol XML, SOAP envelopes, decrypted documents, and metadata.',
	},
	'xml-security-algorithms.md': {
		title: 'XML Signature and XML Encryption algorithms',
		description:
			'The Conformance §4 algorithms a typed identity provider and service provider sign, verify, encrypt, and decrypt with, and the `AlgorithmPolicy` defaults.',
	},
};

const repositoryFiles = [
	'examples/mdq-client/README.md',
	'interop/attribute_query.py',
	'interop/spid/issuer.md',
	'interop/spring/selection.md',
	'src/api/paos/protocol.rs',
	'src/crypto/enc/encrypt.rs',
	'src/tests/attribute_value_content.rs',
	'tests/attribute_query.rs',
	'tests/conformance_algorithms.rs',
	'tests/fixtures/PROVENANCE.md',
	'tests/fixtures/interop/itfoxtec-4.23.1/sp.xml',
	'tests/metadata_x509data_keys.rs',
	'tests/paos_metadata.rs',
	'tests/paos_sso.rs',
];

export const pagesOutsideRecords = {
	'../../site/src/content/docs/reference/coverage.md': '../coverage.md',
	...Object.fromEntries(
		repositoryFiles.map((file) => [`../../${file}`, `https://github.com/salasebas/saml-rs/blob/main/${file}`]),
	),
};
