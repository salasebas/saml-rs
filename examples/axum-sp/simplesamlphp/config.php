<?php
require __DIR__ . '/config.php.dist';

$config['baseurlpath'] = 'http://127.0.0.1:8499/';
$config['secretsalt'] = 'local-test-only';
$config['enable.saml20-idp'] = true;
$config['module.enable']['exampleauth'] = true;
$config['logging.handler'] = 'errorlog';
$config['cachedir'] = '/tmp/simplesamlphp';
