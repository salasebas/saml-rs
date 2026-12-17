<?php
use SAML2\Compat\ContainerSingleton;
use SAML2\HTTPArtifact;
use SAML2\Message;
use SimpleSAML\Compat\SspContainer;
use SimpleSAML\Configuration;
use SimpleSAML\Module\saml\Message as Saml;

require 'vendor/autoload.php';
ContainerSingleton::setContainer(new SspContainer());
parse_str(parse_url(trim(fgets(STDIN)), PHP_URL_QUERY), $_REQUEST);
$sp = Configuration::loadFromArray([
    'entityid' => 'https://sp.example.org',
    'certificate' => 'sp.cer',
    'privatekey' => 'sp.pem',
]);
$binding = new HTTPArtifact();
$binding->setSPMetadata($sp);
$server = proc_open(['php84', '-S', '127.0.0.1:8080', 'resolve.php'], [STDIN, STDOUT, STDERR], $pipes);
try {
    for ($i = 0; $i < 100 && !@fsockopen('127.0.0.1', 8080); ++$i) {
        usleep(10000);
    }
    $response = $binding->receive();
} finally {
    proc_terminate($server);
    proc_close($server);
}
$idp = SimpleSAML\Metadata\MetaDataStorageHandler::getMetadataHandler()
    ->getMetaDataConfig("https://idp.example.org", "saml20-idp-remote");
$doc = new DOMDocument();
$doc->load('/tmp/answer.xml');
$protocol = "urn:oasis:names:tc:SAML:2.0:protocol";
$outer = Message::fromXML($doc->getElementsByTagNameNS($protocol, "ArtifactResponse")->item(0));
$inner = Message::fromXML($outer->getAny());
if (!Saml::checkSign($idp, $outer) || !Saml::checkSign($idp, $inner)) {
    throw new Exception('Missing signature');
}
if ($response->getId() !== $inner->getId()
    || $response->getRelayState() !== 'https://sp.example.org/return?a=+&b=%25') {
    throw new Exception('Unexpected response or RelayState');
}
$_SERVER['HTTPS'] = 'on';
$_SERVER['HTTP_HOST'] = 'sp.example.org';
$_SERVER['REQUEST_URI'] = '/acs';
$_SERVER['SERVER_PORT'] = 443;
(new SimpleSAML\Utils\HTTP())->checkURLAllowed($response->getRelayState());
Saml::processResponse($sp, $idp, $inner, isUnsolicited: true);
$assertions = Saml::processResponse($sp, $idp, $response, isUnsolicited: true);
if (count($assertions) !== 1 || $assertions[0]->getNameId()?->getValue() !== 'alice') {
    throw new Exception('Unexpected subject');
}
fwrite(STDERR, "ArtifactResponse and Response verified. RelayState preserved for alice.\n");
