<?php
$attendu = '__PASS__';
$fourni = $_REQUEST['pass'] ?? '';
if ($attendu !== '' && !hash_equals($attendu, $fourni)) { http_response_code(401); echo 'ERROR: pass'; exit; }
$to = $_REQUEST['to'] ?? '';
$from = $_REQUEST['from'] ?? '';
$sujet = $_REQUEST['subject'] ?? 'test';
$corps = $_REQUEST['body'] ?? 'test';
if ($to === '' || $from === '') { echo 'ERROR: missing'; exit; }
$entetes = "From: $from\r\nReply-To: $from\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n";
echo @mail($to, $sujet, $corps, $entetes) ? 'SENT' : 'ERROR: mail';
