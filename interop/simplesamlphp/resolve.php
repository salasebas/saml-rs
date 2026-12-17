<?php
file_put_contents('php://stdout', base64_encode(file_get_contents('php://input')) . "\n");
$xml = base64_decode(trim(fgets(fopen('php://stdin', 'r'))), true);
file_put_contents('/tmp/answer.xml', $xml);
header('Content-Type: text/xml');
echo $xml;
