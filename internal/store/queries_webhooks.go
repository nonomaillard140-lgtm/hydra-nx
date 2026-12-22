package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

// Webhook est un point de livraison d evenements.
type Webhook struct {
	ID     int64    `json:"id"`
	UserID int64    `json:"user_id"`
	Url    string   `json:"url"`
	Events []string `json:"events"`
	Secret string   `json:"secret"`
	Active bool     `json:"active"`
}

// Livraison est une tentative d envoi vers un webhook.
type Livraison struct {
	ID         int64
	WebhookID  int64
	Evenement  string
	Charge     string
	Tentatives int
	Statut     string
	Code       int
	Prochaine  string
	CreeLe     string
	Url        string
	Secret     string
}

// Evenements reconnus.
var Evenements = []string{"hit.created", "job.finished"}

// EvenementConnu indique si le nom est reconnu.
func EvenementConnu(nom string) bool {
	for _, e := range Evenements {
		if e == nom {
			return true
		}
	}
	return false
}

// Uniques retire vides et doublons d une liste.
func Uniques(events []string) []string {
	vus := make(map[string]bool, len(events))
	propres := make([]string, 0, len(events))
	for _, e := range events {
		e = strings.TrimSpace(e)
		if e == "" || vus[e] {
			continue
		}
		vus[e] = true
		propres = append(propres, e)
	}
	return propres
}

// CreerWebhook enregistre un webhook et renvoie son secret.
func (s *Store) CreerWebhook(ctx context.Context, userID int64, url string, events []string) (string, error) {
	secret := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		return "", err
	}
	clair := hex.EncodeToString(secret)
	_, err := s.db.ExecContext(ctx, "INSERT INTO webhooks(user_id,url,events,secret,created_at) VALUES(?,?,?,?,?)", userID, url, strings.Join(Uniques(events), ","), clair, time.Now().UTC().Format(time.RFC3339))
	return clair, err
}

// Webhooks liste les webhooks d un utilisateur.
func (s *Store) Webhooks(ctx context.Context, userID int64) ([]Webhook, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id,user_id,url,events,secret,active FROM webhooks WHERE user_id=? ORDER BY id DESC", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	liste := make([]Webhook, 0)
	for rows.Next() {
		var w Webhook
		var events string
		if err := rows.Scan(&w.ID, &w.UserID, &w.Url, &events, &w.Secret, &w.Active); err != nil {
			return nil, err
		}
		w.Events = strings.Split(events, ",")
		liste = append(liste, w)
	}
	return liste, rows.Err()
}

// CompterWebhooks compte les webhooks d un utilisateur.
func (s *Store) CompterWebhooks(ctx context.Context, userID int64) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(1) FROM webhooks WHERE user_id=?", userID).Scan(&n)
	return n, err
}

// PossedeWebhook indique si le webhook appartient a l utilisateur.
func (s *Store) PossedeWebhook(ctx context.Context, id, userID int64) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(1) FROM webhooks WHERE id=? AND user_id=?", id, userID).Scan(&n)
	return n == 1, err
}

// SupprimerWebhook retire un webhook et ses livraisons.
func (s *Store) SupprimerWebhook(ctx context.Context, id, userID int64) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	resultat, err := tx.ExecContext(ctx, "DELETE FROM webhooks WHERE id=? AND user_id=?", id, userID)
	if err != nil {
		return false, err
	}
	modifies, err := resultat.RowsAffected()
	if err != nil || modifies == 0 {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM deliveries WHERE webhook_id=?", id); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// EmpilerLivraison met en file une livraison par webhook abonne.
func (s *Store) EmpilerLivraison(ctx context.Context, userID int64, evenement string, charge []byte) error {
	corps, err := json.Marshal(map[string]any{"event": evenement, "at": time.Now().Unix(), "data": json.RawMessage(charge)})
	if err != nil {
		return err
	}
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
		if _, err := s.db.ExecContext(ctx, "INSERT INTO deliveries(webhook_id,event,charge,status,next_at,created_at) VALUES(?,?,?,?,?,?)", id, evenement, string(corps), "pending", maintenant, maintenant); err != nil {
			return err
		}
	}
	return nil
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
WHERE d.status=? AND d.next_at<=? AND w.active=1 ORDER BY d.id LIMIT ?`, "pending", time.Now().UTC().Format(time.RFC3339), limite)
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

// CloreLivraison enregistre l issue d une tentative.
func (s *Store) CloreLivraison(ctx context.Context, id int64, statut string, code int, prochaine time.Time) error {
	_, err := s.db.ExecContext(ctx, "UPDATE deliveries SET status=?, attempts=attempts+1, code=?, next_at=? WHERE id=?", statut, code, prochaine.UTC().Format(time.RFC3339), id)
	return err
}

// Livraisons renvoie les dernieres livraisons d un webhook.
func (s *Store) Livraisons(ctx context.Context, webhookID, userID int64, limite int) ([]Livraison, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT d.id,d.event,d.status,d.attempts,COALESCE(d.code,0),d.next_at,d.created_at
FROM deliveries d JOIN webhooks w ON w.id=d.webhook_id
WHERE d.webhook_id=? AND w.user_id=? ORDER BY d.id DESC LIMIT ?`, webhookID, userID, limite)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	liste := make([]Livraison, 0)
	for rows.Next() {
		var l Livraison
		if err := rows.Scan(&l.ID, &l.Evenement, &l.Statut, &l.Tentatives, &l.Code, &l.Prochaine, &l.CreeLe); err != nil {
			return nil, err
		}
		l.WebhookID = webhookID
		liste = append(liste, l)
	}
	return liste, rows.Err()
}

// PurgerLivraisons supprime les livraisons terminees avant une date.
func (s *Store) PurgerLivraisons(ctx context.Context, avant time.Time) (int64, error) {
	resultat, err := s.db.ExecContext(ctx, "DELETE FROM deliveries WHERE status IN (?,?) AND created_at<?", "delivered", "failed", avant.UTC().Format(time.RFC3339))
	if err != nil {
		return 0, err
	}
	return resultat.RowsAffected()
}

// BasculerWebhook active ou desactive un webhook.
func (s *Store) BasculerWebhook(ctx context.Context, id, userID int64, actif bool) (bool, error) {
	resultat, err := s.db.ExecContext(ctx, "UPDATE webhooks SET active=? WHERE id=? AND user_id=?", actif, id, userID)
	if err != nil {
		return false, err
	}
	modifies, err := resultat.RowsAffected()
	return modifies == 1, err
}
