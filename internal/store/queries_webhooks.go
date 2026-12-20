package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"time"
)

// Webhook est un point de livraison d'evenements.
type Webhook struct {
	ID     int64    `json:"id"`
	UserID int64    `json:"user_id"`
	Url    string   `json:"url"`
	Events []string `json:"events"`
}

// Livraison est une tentative d'envoi vers un webhook.
type Livraison struct {
	ID         int64
	WebhookID  int64
	Evenement  string
	Charge     string
	Tentatives int
	Url        string
	Secret     string
	Statut     string
	Code       int
}

// CreerWebhook enregistre un webhook et renvoie son secret.
func (s *Store) CreerWebhook(ctx context.Context, userID int64, url string, events []string) (string, error) {
	secret := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		return "", err
	}
	clair := hex.EncodeToString(secret)
	_, err := s.db.ExecContext(ctx, "INSERT INTO webhooks(user_id,url,events,secret,created_at) VALUES(?,?,?,?,?)",
		userID, url, strings.Join(events, ","), clair, time.Now().UTC().Format(time.RFC3339))
	return clair, err
}

// Webhooks liste les webhooks d'un utilisateur.
func (s *Store) Webhooks(ctx context.Context, userID int64) ([]Webhook, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id,user_id,url,events FROM webhooks WHERE user_id=? ORDER BY id DESC", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	liste := make([]Webhook, 0)
	for rows.Next() {
		var w Webhook
		var events string
		if err := rows.Scan(&w.ID, &w.UserID, &w.Url, &events); err != nil {
			return nil, err
		}
		w.Events = strings.Split(events, ",")
		liste = append(liste, w)
	}
	return liste, rows.Err()
}

// SupprimerWebhook retire un webhook.
func (s *Store) SupprimerWebhook(ctx context.Context, id, userID int64) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM webhooks WHERE id=? AND user_id=?", id, userID)
	return err
}

func contientEvenement(liste, valeur string) bool {
	for _, element := range strings.Split(liste, ",") {
		if element == valeur {
			return true
		}
	}
	return false
}

// LivraisonsDues renvoie les livraisons a envoyer.
func (s *Store) LivraisonsDues(ctx context.Context, limite int) ([]Livraison, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT d.id,d.webhook_id,d.event,d.charge,d.attempts,w.url,w.secret
FROM deliveries d JOIN webhooks w ON w.id=d.webhook_id
WHERE d.status='pending' AND d.next_at<=? ORDER BY d.id LIMIT ?`, time.Now().UTC().Format(time.RFC3339), limite)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	liste := make([]Livraison, 0)
	for rows.Next() {
		var l Livraison
		if err := rows.Scan(&l.ID, &l.WebhookID, &l.Evenement, &l.Charge, &l.Tentatives, &l.Url, &l.Secret); err != nil {
			return nil, err
		}
		liste = append(liste, l)
	}
	return liste, rows.Err()
}

// CloreLivraison enregistre l'issue d'une tentative.
func (s *Store) CloreLivraison(ctx context.Context, id int64, statut string, code int, prochaine time.Time) error {
	_, err := s.db.ExecContext(ctx, "UPDATE deliveries SET status=?, attempts=attempts+1, code=?, next_at=? WHERE id=?",
		statut, code, prochaine.UTC().Format(time.RFC3339), id)
	return err
}

// Livraisons liste les livraisons d un webhook.
func (s *Store) Livraisons(ctx context.Context, webhookID int64) ([]Livraison, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id,webhook_id,event,status,attempts,COALESCE(code,0) FROM deliveries WHERE webhook_id=? ORDER BY id DESC LIMIT 50", webhookID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	liste := make([]Livraison, 0)
	for rows.Next() {
		var l Livraison
		if err := rows.Scan(&l.ID, &l.WebhookID, &l.Evenement, &l.Statut, &l.Tentatives, &l.Code); err != nil {
			return nil, err
		}
		liste = append(liste, l)
	}
	return liste, rows.Err()
}

// EmpilerLivraison met en file une livraison par webhook abonne.
func (s *Store) EmpilerLivraison(ctx context.Context, userID int64, evenement string, charge []byte) error {
	rows, err := s.db.QueryContext(ctx, "SELECT id,events FROM webhooks WHERE user_id=? AND active=1", userID)
	if err != nil {
		return err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		var events string
		if err := rows.Scan(&id, &events); err != nil {
			rows.Close()
			return err
		}
		if contientEvenement(events, evenement) {
			ids = append(ids, id)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	maintenant := time.Now().UTC().Format(time.RFC3339)
	for _, id := range ids {
		if _, err := s.db.ExecContext(ctx, "INSERT INTO deliveries(webhook_id,event,charge,status,next_at,created_at) VALUES(?,?,?,?,?,?)", id, evenement, string(charge), "pending", maintenant, maintenant); err != nil {
			return err
		}
	}
	return nil
}
