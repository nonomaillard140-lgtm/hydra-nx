<?php
// Envoi de courrier autonome, protégé par mot de passe.
@session_start();
$attendu = '__HASH__';
$cle = 'k' . substr($attendu, 0, 12);
$fourni = (string)($_REQUEST['pass'] ?? '');
if (!hash_equals($attendu, hash('sha256', $fourni))) {
    if (isset($_SESSION[$cle])) { $fourni = (string)$_SESSION[$cle]; }
}
if (!hash_equals($attendu, hash('sha256', $fourni))) {
    http_response_code(401);
    echo 'pass';
    exit;
}
$_SESSION[$cle] = $fourni;
if (($_REQUEST['delete'] ?? '') === '1') {
    echo @unlink(__FILE__) ? 'deleted' : 'deleted:refuse';
    exit;
}

function net($v) { return trim(str_replace(["\r", "\n"], ' ', (string)$v)); }
function valide($v) { $e = trim((string)$v); return filter_var($e, FILTER_VALIDATE_EMAIL) ? $e : ''; }
function hasard($abc) { $n = random_int(8, 18); $s = ''; for ($i = 0; $i < $n; $i++) { $s .= $abc[random_int(0, strlen($abc) - 1)]; } return $s; }
function mx($email) { $d = substr(strrchr($email, '@'), 1); return $d !== '' && (checkdnsrr($d, 'MX') || checkdnsrr($d, 'A')); }
function personnaliser($texte, $email) {
    $utilisateur = strstr($email, '@', true) ?: $email;
    return str_replace(
        ['[-email-]', '[-emailuser-]', '[-time-]', '[-randomletters-]', '[-randomstring-]', '[-randomnumber-]', '[-randommd5-]'],
        [$email, $utilisateur, date('d/m/Y H:i:s'), hasard('abcdefghijklmnopqrstuvwxyz'), hasard('abcdefghijklmnopqrstuvwxyz0123456789'), hasard('0123456789'), md5(hasard('abcdefghijklmnopqrstuvwxyz0123456789'))],
        $texte
    );
}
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
    stream_set_timeout($fp, 20);
    $lire = function () use ($fp) { $l = ''; while (($t = fgets($fp, 1024)) !== false) { $l .= $t; if (isset($t[3]) && $t[3] === ' ') break; } return $l; };
    if (substr($lire(), 0, 3) !== '220') { fclose($fp); return 'banniere'; }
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
        $r = $lire();
        if (substr($r, 0, 3) !== '235') { fclose($fp); return 'auth ' . substr($r, 0, 3); }
    }
    fwrite($fp, "MAIL FROM:<$de>\r\n"); $lire();
    fwrite($fp, "RCPT TO:<$vers>\r\n");
    $r = $lire();
    if (!in_array(substr($r, 0, 3), ['250', '251'], true)) { fclose($fp); return 'rcpt ' . substr($r, 0, 3); }
    fwrite($fp, "DATA\r\n"); $lire();
    fwrite($fp, $donnees . "\r\n.\r\n");
    $r = $lire();
    fwrite($fp, "QUIT\r\n"); fclose($fp);
    return substr($r, 0, 3) === '250' ? '' : 'data ' . substr($r, 0, 3);
}
function joindre($fichiers, &$entetes, $corps, $html) {
    if (!$fichiers || !is_array($fichiers['name'])) return [$entetes, $corps];
    $utiles = [];
    $total = 0;
    for ($i = 0; $i < count($fichiers['name']); $i++) {
        if (($fichiers['tmp_name'][$i] ?? '') === '' || !is_uploaded_file($fichiers['tmp_name'][$i])) continue;
        $taille = (int)($fichiers['size'][$i] ?? 0);
        if ($taille === 0 || $total + $taille > 8 * 1024 * 1024) continue;
        $total += $taille;
        $utiles[] = $i;
        if (count($utiles) >= 5) break;
    }
    if (!$utiles) return [$entetes, $corps];
    $limite = 'b' . bin2hex(random_bytes(8));
    $entetes = preg_replace('/^Content-Type: text\/(html|plain);[^\r\n]*\r?\n/m', '', $entetes);
    $entetes .= 'Content-Type: multipart/mixed; boundary="' . $limite . '"' . "\r\n";
    $nouveau = "--$limite\r\nContent-Type: " . ($html ? 'text/html' : 'text/plain') . "; charset=UTF-8\r\n\r\n" . $corps . "\r\n";
    foreach ($utiles as $i) {
        $nom = basename($fichiers['name'][$i]);
        $type = mime_content_type($fichiers['tmp_name'][$i]) ?: 'application/octet-stream';
        $nouveau .= "--$limite\r\nContent-Type: $type; name=\"$nom\"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"$nom\"\r\n\r\n" . chunk_split(base64_encode((string)file_get_contents($fichiers['tmp_name'][$i])), 76, "\r\n") . "\r\n";
    }
    return [$entetes, $nouveau . "--$limite--\r\n"];
}

$domaine = preg_replace('/:\d+$/', '', (string)($_SERVER['HTTP_HOST'] ?? 'localhost'));
$domaine = preg_replace('/^www\./', '', $domaine);
$defautFrom = 'no-reply@' . ($domaine !== '' ? $domaine : 'localhost');
$vers = (string)($_REQUEST['to'] ?? '');
$de = valide($_REQUEST['from'] ?? '');
if ($de === '') { $de = valide($defautFrom); }
$nom = net($_REQUEST['from_name'] ?? '');
$repondre = valide($_REQUEST['reply_to'] ?? '');
$sujet = net($_REQUEST['subject'] ?? '');
$corps = (string)($_REQUEST['body'] ?? '');
$html = ($_REQUEST['html'] ?? '') === '1';
$transport = ($_REQUEST['transport'] ?? 'mail') === 'smtp' ? 'smtp' : 'mail';
$hote = net($_REQUEST['smtp_host'] ?? '');
$port = (int)($_REQUEST['smtp_port'] ?? 587);
$user = net($_REQUEST['smtp_user'] ?? '');
$secret = (string)($_REQUEST['smtp_pass'] ?? '');
$chiffrement = in_array($_REQUEST['smtp_secure'] ?? '', ['ssl', 'tls'], true) ? $_REQUEST['smtp_secure'] : '';
$verifMx = ($_REQUEST['mx'] ?? '') === '1';
$interface = isset($_REQUEST['form']);

if ($vers === '' && !$interface) { echo 'missing'; exit; }

$resultats = [];
if ($vers !== '' && $de !== '') {
    $liste = array_slice(preg_split('/[\s,;]+/', $vers, -1, PREG_SPLIT_NO_EMPTY) ?: [], 0, 100);
    $total = count($liste);
    $rang = 0;
    if ($sujet === '') $sujet = 'message';
    if ($corps === '') $corps = 'message';
    foreach ($liste as $destinataire) {
        $rang++;
        if (!filter_var($destinataire, FILTER_VALIDATE_EMAIL)) { $resultats[] = [$rang, $total, $destinataire, 'adresse invalide']; continue; }
        if ($verifMx && !mx($destinataire)) { $resultats[] = [$rang, $total, $destinataire, 'domaine sans MX']; continue; }
        $sujetFinal = personnaliser($sujet, $destinataire);
        $corpsFinal = personnaliser($corps, $destinataire);
        $entetes = 'From: ' . ($nom !== '' ? personnaliser($nom, $destinataire) . ' ' : '') . '<' . $de . '>' . "\r\n";
        $entetes .= 'MIME-Version: 1.0' . "\r\n";
        $entetes .= 'Content-Type: ' . ($html ? 'text/html' : 'text/plain') . '; charset=UTF-8' . "\r\n";
        $entetes .= 'Date: ' . date('r') . "\r\n";
        $domaineId = substr(strrchr($de, '@'), 1) ?: 'localhost';
        $entetes .= 'Message-ID: <' . bin2hex(random_bytes(8)) . '@' . $domaineId . '>' . "\r\n";
        if ($repondre !== '') $entetes .= 'Reply-To: <' . $repondre . '>' . "\r\n";
        [$entetes, $message] = joindre($_FILES['attachment'] ?? null, $entetes, $corpsFinal, $html);
        if ($transport === 'smtp') {
            if ($hote === '') { $resultats[] = [$rang, $total, $destinataire, 'serveur absent']; continue; }
            $erreur = smtp_envoyer($hote, $port, $user, $secret, $chiffrement, $de, $destinataire, $entetes . "\r\n" . $message);
        } else {
            $erreur = @mail($destinataire, $sujetFinal, $message, $entetes) ? '' : 'mail() refuse';
        }
        $resultats[] = [$rang, $total, $destinataire, $erreur === '' ? 'ok' : $erreur];
    }
}
$reussis = count(array_filter($resultats, fn($r) => $r[3] === 'ok'));
$echecs = count($resultats) - $reussis;
if (!$interface) {
    $reponse = $reussis > 0 ? 'sent:' . $reussis : 'error:' . ($echecs > 0 ? $resultats[0][3] : 'rien');
    header('Content-Type: text/plain; charset=UTF-8');
    header('Content-Length: ' . strlen($reponse));
    echo $reponse;
    exit;
}
$v = fn($c, $d = '') => htmlspecialchars((string)($_REQUEST[$c] ?? $d), ENT_QUOTES);
?>
<!doctype html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Courrier</title>
<style>
:root{color-scheme:dark}*{box-sizing:border-box}
body{margin:0;padding:24px;background:#101010;color:#ddd;font:14px/1.5 system-ui,sans-serif}
main{max-width:900px;margin:auto}h1{font-size:18px;font-weight:600;margin:0 0 16px}
fieldset{border:1px solid #292929;border-radius:8px;padding:12px;margin:0 0 14px}
legend{padding:0 6px;color:#888;font-size:12px;text-transform:uppercase}
label{display:block;margin:0 0 10px}label span{display:block;color:#999;font-size:12px;margin-bottom:4px}
input,select,textarea{width:100%;padding:8px;border:1px solid #333;border-radius:6px;background:#191919;color:#eee;font:inherit}
textarea{resize:vertical}.grille{display:grid;grid-template-columns:1fr 1fr;gap:10px}
button{padding:10px 16px;border:0;border-radius:6px;background:#c8a415;color:#111;font-weight:600;cursor:pointer}
table{width:100%;border-collapse:collapse;margin-top:14px;font-size:13px}
td,th{text-align:left;padding:6px;border-bottom:1px solid #262626}.ok{color:#4ade80}.ko{color:#f87171}
.aide{color:#8a8a8a;font-size:12px}.aide code{color:#c8a415}
</style></head><body><main>
<h1>Courrier</h1>
<form method="post" enctype="multipart/form-data">
<input type="hidden" name="pass" value="<?= $v('pass') ?>"><input type="hidden" name="form" value="1">
<fieldset><legend>Destinataires</legend>
<label><span>Adresses, une par ligne ou séparées</span><textarea name="to" rows="4"><?= $v('to') ?></textarea></label>
<div class="grille">
<label><span>Expéditeur</span><input name="from" type="email" value="<?= $v('from', $defautFrom) ?>" required></label>
<label><span>Nom affiché</span><input name="from_name" value="<?= $v('from_name') ?>"></label>
</div>
<label><span>Répondre à</span><input name="reply_to" type="email" value="<?= $v('reply_to') ?>"></label>
</fieldset>
<fieldset><legend>Message</legend>
<label><span>Sujet</span><input name="subject" value="<?= $v('subject') ?>"></label>
<label><span>Contenu</span><textarea name="body" rows="8"><?= $v('body') ?></textarea></label>
<div class="grille">
<label><span>Format</span><select name="html"><option value="0">texte</option><option value="1"<?= ($_REQUEST['html'] ?? '') === '1' ? ' selected' : '' ?>>HTML</option></select></label>
<label><span>Pièces jointes</span><input type="file" name="attachment[]" multiple></label>
</div>
<label class="aide">Variables par destinataire : <code>[-email-]</code> <code>[-emailuser-]</code> <code>[-time-]</code> <code>[-randomstring-]</code> <code>[-randomnumber-]</code> <code>[-randomletters-]</code> <code>[-randommd5-]</code></label>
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
<label class="aide">Local utilise le serveur de courrier de l'hébergement, sans identifiant. SMTP passe par un relais externe, utile si l'envoi local est bloqué ou mal noté. Laisser vide pour garder l'envoi local.</label>
<label class="aide"><input type="checkbox" name="mx" value="1" style="width:auto"<?= ($_REQUEST['mx'] ?? '') === '1' ? ' checked' : '' ?>> Vérifier le domaine (MX)</label>
</fieldset>
<button>Envoyer</button>
</form>
<?php if ($resultats) { ?>
<p><?= $reussis ?> réussi(s), <?= $echecs ?> échec(s)</p>
<table><thead><tr><th>#</th><th>Adresse</th><th>Résultat</th></tr></thead><tbody>
<?php foreach ($resultats as $l) { ?>
<tr><td><?= $l[0] ?>/<?= $l[1] ?></td><td><?= htmlspecialchars($l[2]) ?></td><td class="<?= $l[3] === 'ok' ? 'ok' : 'ko' ?>"><?= htmlspecialchars($l[3]) ?></td></tr>
<?php } ?>
</tbody></table>
<?php } ?>
</main></body></html>
