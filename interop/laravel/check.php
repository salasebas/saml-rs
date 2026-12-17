<?php

use OneLogin\Saml2\Auth;
use OneLogin\Saml2\ValidationError;
use Slides\Saml2\Auth as LaravelAuth;
use Slides\Saml2\Models\Tenant;

require __DIR__ . '/vendor/autoload.php';

$_SERVER['HTTPS'] = 'on';
$_SERVER['HTTP_HOST'] = 'sp.example.com';
$_SERVER['SERVER_PORT'] = 443;
$_SERVER['REQUEST_URI'] = '/acs';
$_POST['SAMLResponse'] = trim(stream_get_contents(STDIN));

$xml = new DOMDocument();
$xml->loadXML(base64_decode($_POST['SAMLResponse'], true), LIBXML_NONET);
$roles = [];
foreach ($xml->getElementsByTagNameNS('urn:oasis:names:tc:SAML:2.0:assertion', 'Attribute') as $attribute) {
    if ($attribute->getAttribute('Name') === 'role') {
        $roles[] = [$attribute->getAttribute('NameFormat'), trim($attribute->textContent)];
    }
}
if ($roles !== [
    ['urn:oasis:names:tc:SAML:2.0:attrname-format:basic', 'auditor'],
    ['urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified', 'viewer'],
]) {
    throw new RuntimeException('Expected two role attributes with distinct formats');
}

foreach ([false, true] as $allow) {
    $auth = new Auth([
        'strict' => true,
        'sp' => [
            'entityId' => 'https://sp.example.com/metadata',
            'assertionConsumerService' => ['url' => 'https://sp.example.com/acs'],
        ],
        'idp' => [
            'entityId' => 'https://idp.example.com/metadata',
            'singleSignOnService' => ['url' => 'https://idp.example.com/sso'],
            'x509cert' => file_get_contents(__DIR__ . '/idp.cer'),
        ],
        'security' => ['allowRepeatAttributeName' => $allow],
    ]);
    $laravel = new LaravelAuth($auth, new Tenant());
    try {
        $errors = $laravel->acs();
    } catch (ValidationError $error) {
        if ($allow || $error->getCode() !== ValidationError::DUPLICATED_ATTRIBUTE_NAME_FOUND) {
            throw $error;
        }
        echo "off: ", $error->getMessage(), "\n";
        continue;
    }
    if ($errors !== null) {
        throw new RuntimeException($auth->getLastErrorReason() ?? json_encode($errors));
    }
    $attributes = $laravel->getSaml2User()->getAttributes();
    if (!$allow || $attributes !== ['role' => ['auditor', 'viewer']]) {
        throw new RuntimeException('Unexpected attributes: ' . json_encode($attributes));
    }
    echo "on: ", json_encode($attributes), "\n";
}
