<?php
$format = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
$metadata['urn:example:simplesamlphp'] = [
    'host' => '__DEFAULT__',
    'privatekey' => 'keycloak-realm-key.pem',
    'certificate' => 'keycloak-realm-cert.pem',
    'auth' => 'local',
    'SingleSignOnServiceBinding' => [
        'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect',
        'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST',
    ],
    'validate.authnrequest' => true,
    'validate.logout' => true,
    'redirect.sign' => true,
    'saml20.sign.response' => true,
    'attributes.NameFormat' => 'urn:oasis:names:tc:SAML:2.0:attrname-format:uri',
    'NameIDFormat' => [$format],
    'authproc' => [
        100 => ['class' => 'core:AttributeMap', 'name2oid'],
        1 => [
            'class' => 'saml:AttributeNameID',
            'identifyingAttributes' => ['uid'],
            'Format' => $format,
        ],
    ],
];
