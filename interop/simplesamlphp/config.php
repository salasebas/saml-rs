<?php
require __DIR__ . '/config.php.dist';
$config['baseurlpath'] = 'https://sp.example.org/';
$config['secretsalt'] = 'local-test-only';
$config['logging.handler'] = 'errorlog';
$config['cachedir'] = '/tmp/simplesamlphp';
