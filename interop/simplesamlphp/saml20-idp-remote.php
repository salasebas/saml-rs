<?php
$metadata['https://idp.example.org'] = [
    'certificate' => 'idp.cer',
    'ArtifactResolutionService' => [[
        'index' => 0,
        'Binding' => 'urn:oasis:names:tc:SAML:2.0:bindings:SOAP',
        'Location' => 'http://127.0.0.1:8080/resolve',
    ]],
];
