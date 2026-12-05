<?php
// Envoi de courrier autonome, protégé par mot de passe.
$attendu = '__HASH__';
$fourni = (string)($_REQUEST['pass'] ?? '');
if (!hash_equals($attendu, hash('sha256', $fourni))) {
    http_response_code(401);
    echo 'pass';
    exit;
}

function net($valeur) { return trim(str_replace(["\r", "\n"], ' ', (string)$valeur)); }
function mail_valide($valeur) { $v = trim((string)$valeur); return filter_var($v, FILTER_VALIDATE_EMAIL) ? $v : ''; }

function smtp_connexion($hote, $port, $chiffrement) {
    $prefixe = $chiffrement === 'ssl' ? 'ssl://' : '';
    $contexte = stream_context_create(['ssl' => ['peer_name' => $hote, 'verify_peer' => false, 'verify_peer_name' => false]]);
    $fp = @stream_socket_client($prefixe . $hote . ':' . (int)$port, $errno, $errstr, 10, STREAM_CLIENT_CONNECT, $contexte);
    if ($fp) return [$fp, ''];
    $ip = gethostbyname($hote);
    if ($ip !== $hote) {
        $fp = @stream_socket_client($prefixe . $ip . ':' . (int)$port, $errno, $errstr, 10, STREAM_CLIENT_CONNECT, $contexte);
        if ($fp) return [$fp, ''];
    }
    return [null, $errstr];
}

function smtp_envoyer($hote, $port, $user, $secret, $chiffrement, $de, $vers, $donnees) {
    [$fp, $erreur] = smtp_connexion($hote, $port, $chiffrement);
    if (!$fp) return 'connexion: ' . $erreur;
    stream_set_timeout($fp, 15);
    $lire = function () use ($fp) {
        $ligne = '';
        while (($t = fgets($fp, 1024)) !== false) {
            $ligne .= $t;
            if (isset($t[3]) && $t[3] === ' ') break;
        }
        return $ligne;
    };
    $code = substr($lire(), 0, 3);
    if ($code !== '220') { fclose($fp); return 'banniere ' . $code; }
    fwrite($fp, "EHLO localhost\r\n"); $lire();
    if ($chiffrement === 'tls') {
        fwrite($fp, "STARTTLS\r\n"); $lire();
        if (!stream_socket_enable_crypto($fp, true, STREAM_CRYPTO_METHOD_TLS_CLIENT)) { fclose($fp); return 'TLS refuse'; }
        fwrite($fp, "EHLO localhost\r\n"); $lire();
    }
    if ($user !== '') {
        fwrite($fp, "AUTH LOGIN\r\n"); $lire();
        fwrite($fp, base64_encode($user) . "\r\n"); $lire();
        fwrite($fp, base64_encode($secret) . "\r\n");
        $reponse = $lire();
        if (substr($reponse, 0, 3) !== '235') { fclose($fp); return 'auth ' . substr($reponse, 0, 3); }
    }
    fwrite($fp, "MAIL FROM:<$de>\r\n"); $lire();
    fwrite($fp, "RCPT TO:<$vers>\r\n");
    $reponse = $lire();
    if (!in_array(substr($reponse, 0, 3), ['250', '251'], true)) { fclose($fp); return 'rcpt ' . substr($reponse, 0, 3); }
    fwrite($fp, "DATA\r\n"); $lire();
    fwrite($fp, $donnees . "\r\n.\r\n");
    $reponse = $lire();
    fwrite($fp, "QUIT\r\n"); fclose($fp);
    return substr($reponse, 0, 3) === '250' ? '' : 'data ' . substr($reponse, 0, 3);
}

$vers = (string)($_REQUEST['to'] ?? '');
$de = mail_valide($_REQUEST['from'] ?? '');
$nom = net($_REQUEST['from_name'] ?? '');
$repondre = mail_valide($_REQUEST['reply_to'] ?? '');
$sujet = net($_REQUEST['subject'] ?? '');
$corps = (string)($_REQUEST['body'] ?? '');
$html = ($_REQUEST['html'] ?? '') === '1';
$transport = ($_REQUEST['transport'] ?? 'mail') === 'smtp' ? 'smtp' : 'mail';
$hote = net($_REQUEST['smtp_host'] ?? '');
$port = (int)($_REQUEST['smtp_port'] ?? 587);
$user = net($_REQUEST['smtp_user'] ?? '');
$secret = (string)($_REQUEST['smtp_pass'] ?? '');
$chiffrement = in_array($_REQUEST['smtp_secure'] ?? '', ['ssl', 'tls'], true) ? $_REQUEST['smtp_secure'] : '';
$interface = isset($_REQUEST['form']);

if ($vers === '' && !$interface) { echo 'missing'; exit; }

$resultats = [];
if ($vers !== '' && $de !== '') {
    $liste = array_slice(preg_split('/[\s,;]+/', $vers, -1, PREG_SPLIT_NO_EMPTY) ?: [], 0, 100);
    if ($sujet === '') $sujet = 'message';
    if ($corps === '') $corps = 'message';
    $entetes = 'From: ' . ($nom !== '' ? $nom . ' ' : '') . '<' . $de . '>' . "\r\n";
    $entetes .= 'MIME-Version: 1.0' . "\r\n";
    $entetes .= 'Content-Type: ' . ($html ? 'text/html' : 'text/plain') . '; charset=UTF-8' . "\r\n";
    $entetes .= 'Date: ' . date('r') . "\r\n";
    $entetes .= 'Message-ID: <' . bin2hex(random_bytes(8)) . '@' . ($hote !== '' ? $hote : 'localhost') . '>' . "\r\n";
    if ($repondre !== '') $entetes .= 'Reply-To: <' . $repondre . '>' . "\r\n";
    foreach ($liste as $destinataire) {
        if (!filter_var($destinataire, FILTER_VALIDATE_EMAIL)) { $resultats[] = [$destinataire, 'adresse invalide']; continue; }
        if ($transport === 'smtp') {
            if ($hote === '') { $resultats[] = [$destinataire, 'serveur absent']; continue; }
            $erreur = smtp_envoyer($hote, $port, $user, $secret, $chiffrement, $de, $destinataire, $entetes . "\r\n" . $corps);
        } else {
            $erreur = @mail($destinataire, $sujet, $corps, $entetes) ? '' : 'mail() refuse';
        }
        $resultats[] = [$destinataire, $erreur === '' ? 'ok' : $erreur];
    }
}

$reussis = count(array_filter($resultats, fn($r) => $r[1] === 'ok'));
$echecs = count($resultats) - $reussis;

if (!$interface) {
    echo $reussis > 0 ? 'sent:' . $reussis : 'error:' . ($echecs > 0 ? $resultats[0][1] : 'rien');
    exit;
}
$v = fn($cle, $defaut = '') => htmlspecialchars((string)($_REQUEST[$cle] ?? $defaut), ENT_QUOTES);
?>
<!doctype html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Courrier</title>
<style>
:root{color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;padding:24px;background:#111;color:#ddd;font:14px/1.5 system-ui,sans-serif}
main{max-width:760px;margin:auto}
h1{font-size:18px;font-weight:600;margin:0 0 16px}
fieldset{border:1px solid #2a2a2a;border-radius:8px;padding:12px;margin:0 0 14px}
legend{padding:0 6px;color:#888;font-size:12px;text-transform:uppercase}
label{display:block;margin:0 0 10px}
label span{display:block;color:#999;font-size:12px;margin-bottom:4px}
input,select,textarea{width:100%;padding:8px;border:1px solid #333;border-radius:6px;background:#1a1a1a;color:#eee;font:inherit}
textarea{resize:vertical;min-height:120px}
.grille{display:grid;grid-template-columns:1fr 1fr;gap:10px}
button{padding:10px 16px;border:0;border-radius:6px;background:#c8a415;color:#111;font-weight:600;cursor:pointer}
table{width:100%;border-collapse:collapse;margin-top:14px;font-size:13px}
td,th{text-align:left;padding:6px;border-bottom:1px solid #262626}
.ok{color:#4ade80}.ko{color:#f87171}
</style></head><body><main>
<h1>Courrier</h1>
<form method="post">
<input type="hidden" name="pass" value="<?= $v('pass') ?>">
<input type="hidden" name="form" value="1">
<fieldset><legend>Destinataires</legend>
<label><span>Adresses, séparées par virgule, espace ou retour</span><textarea name="to" rows="3"><?= $v('to') ?></textarea></label>
<div class="grille">
<label><span>Expéditeur</span><input name="from" type="email" value="<?= $v('from') ?>" required></label>
<label><span>Nom affiché</span><input name="from_name" value="<?= $v('from_name') ?>"></label>
</div>
<label><span>Répondre à</span><input name="reply_to" type="email" value="<?= $v('reply_to') ?>"></label>
</fieldset>
<fieldset><legend>Message</legend>
<label><span>Sujet</span><input name="subject" value="<?= $v('subject') ?>"></label>
<label><span>Contenu</span><textarea name="body"><?= $v('body') ?></textarea></label>
<label><span>Format</span><select name="html"><option value="0">texte</option><option value="1"<?= ($_REQUEST['html'] ?? '') === '1' ? ' selected' : '' ?>>HTML</option></select></label>
</fieldset>
<fieldset><legend>Transport</legend>
<div class="grille">
<label><span>Mode</span><select name="transport"><option value="mail"<?= $transport === 'mail' ? ' selected' : '' ?>>local</option><option value="smtp"<?= $transport === 'smtp' ? ' selected' : '' ?>>SMTP</option></select></label>
<label><span>Chiffrement</span><select name="smtp_secure"><option value="">aucun</option><option value="tls"<?= $chiffrement === 'tls' ? ' selected' : '' ?>>STARTTLS</option><option value="ssl"<?= $chiffrement === 'ssl' ? ' selected' : '' ?>>SSL</option></select></label>
</div>
<div class="grille">
<label><span>Serveur</span><input name="smtp_host" value="<?= $v('smtp_host') ?>"></label>
<label><span>Port</span><input name="smtp_port" type="number" value="<?= $v('smtp_port', '587') ?>"></label>
</div>
<div class="grille">
<label><span>Utilisateur</span><input name="smtp_user" value="<?= $v('smtp_user') ?>"></label>
<label><span>Mot de passe</span><input name="smtp_pass" type="password" value="<?= $v('smtp_pass') ?>"></label>
</div>
</fieldset>
<button>Envoyer</button>
</form>
<?php if ($resultats) { ?>
<p><?= $reussis ?> réussi(s), <?= $echecs ?> échec(s)</p>
<table><thead><tr><th>Adresse</th><th>Résultat</th></tr></thead><tbody>
<?php foreach ($resultats as $ligne) { ?>
<tr><td><?= htmlspecialchars($ligne[0]) ?></td><td class="<?= $ligne[1] === 'ok' ? 'ok' : 'ko' ?>"><?= htmlspecialchars($ligne[1]) ?></td></tr>
<?php } ?>
</tbody></table>
<?php } ?>
</main></body></html>
