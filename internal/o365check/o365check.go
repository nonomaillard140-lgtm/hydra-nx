package o365check

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/smtp"
	"strings"
	"time"

	"hydra/internal/addons"
)

// Hote reste variable pour les tests hors ligne.
var Hote = "smtp.office365.com:587"

// loginAuth implémente AUTH LOGIN, seul mécanisme accepté par Microsoft 365.
type loginAuth struct {
	user string
	pass string
}

func (a loginAuth) Start(*smtp.ServerInfo) (string, []byte, error) {
	return "LOGIN", nil, nil
}

func (a loginAuth) Next(depuisServeur []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	invite := strings.ToLower(string(depuisServeur))
	switch {
	case strings.Contains(invite, "username"):
		return []byte(a.user), nil
	case strings.Contains(invite, "password"):
		return []byte(a.pass), nil
	}
	return nil, fmt.Errorf("invite SMTP inattendue: %s", depuisServeur)
}

// Validate tente une authentification SMTP réelle, sans envoyer de message.
func Validate(ctx context.Context, user, secret string) (addons.Result, error) {
	user, secret = strings.TrimSpace(user), strings.TrimSpace(secret)
	if !strings.Contains(user, "@") || len(secret) < 4 {
		return addons.Result{}, fmt.Errorf("identifiants Microsoft 365 non exploitables")
	}
	result := addons.Result{Action: "Révoquer le mot de passe d'application, vérifier les règles de transfert", CheckedAt: time.Now().UTC()}
	dialeur := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialeur.DialContext(ctx, "tcp", Hote)
	if err != nil {
		return addons.Result{}, err
	}
	hote, _, _ := net.SplitHostPort(Hote)
	client, err := smtp.NewClient(conn, hote)
	if err != nil {
		conn.Close()
		return addons.Result{}, err
	}
	defer client.Close()
	if err := client.StartTLS(&tls.Config{ServerName: hote}); err != nil {
		return addons.Result{}, err
	}
	if err := client.Auth(loginAuth{user: user, pass: secret}); err != nil {
		result.Status = addons.StatusRejected
		result.Reason = "Microsoft 365 refuse l'authentification: " + strings.TrimSpace(err.Error())
		return result, nil
	}
	result.Status = addons.StatusValid
	result.Reason = "authentification SMTP acceptée par Microsoft 365"
	result.Scope = user
	return result, nil
}
