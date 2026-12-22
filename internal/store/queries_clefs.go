package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"
)

// Cle est une cle d'API portant des scopes.
type Cle struct {
	ID      int64     `json:"id"`
	UserID  int64     `json:"user_id"`
	Name    string    `json:"name"`
	Scopes  []string  `json:"scopes"`
	Created time.Time `json:"created_at"`
}

func empreinteCle(cle string) string {
	sum := sha256.Sum256([]byte(cle))
	return hex.EncodeToString(sum[:])
}

// CreerCle cree une cle et renvoie sa valeur en clair.
func (s *Store) CreerCle(ctx context.Context, userID int64, nom string, scopes []string) (string, error) {
	brut := make([]byte, 24)
	if _, err := rand.Read(brut); err != nil {
		return "", err
	}
	clair := "ts_live_" + hex.EncodeToString(brut)
	_, err := s.db.ExecContext(ctx, "INSERT INTO api_keys(user_id,name,hash,scopes,created_at) VALUES(?,?,?,?,?)",
		userID, nom, empreinteCle(clair), strings.Join(scopes, ","), time.Now().UTC().Format(time.RFC3339))
	return clair, err
}

// CleValide renvoie la cle correspondant au jeton, si elle existe et n'est pas revoquee.
func (s *Store) CleValide(ctx context.Context, clair string) (Cle, error) {
	var cle Cle
	var scopes string
	var revoque *string
	err := s.db.QueryRowContext(ctx, "SELECT id,user_id,name,scopes,revoked_at FROM api_keys WHERE hash=?", empreinteCle(clair)).
		Scan(&cle.ID, &cle.UserID, &cle.Name, &scopes, &revoque)
	if err != nil {
		return Cle{}, ErrNotFound
	}
	if revoque != nil {
		return Cle{}, ErrNotFound
	}
	cle.Scopes = strings.Split(scopes, ",")
	return cle, nil
}

// ToucherCle note le dernier usage.
func (s *Store) ToucherCle(ctx context.Context, id int64) {
	_, _ = s.db.ExecContext(ctx, "UPDATE api_keys SET last_used_at=? WHERE id=?", time.Now().UTC().Format(time.RFC3339), id)
}

// RevoquerCle invalide une cle.
func (s *Store) RevoquerCle(ctx context.Context, id, userID int64) error {
	_, err := s.db.ExecContext(ctx, "UPDATE api_keys SET revoked_at=? WHERE id=? AND user_id=?", time.Now().UTC().Format(time.RFC3339), id, userID)
	return err
}

// Cles liste les cles d'un utilisateur.
func (s *Store) Cles(ctx context.Context, userID int64) ([]Cle, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id,user_id,name,scopes,created_at FROM api_keys WHERE user_id=? AND revoked_at IS NULL ORDER BY id DESC", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	liste := make([]Cle, 0)
	for rows.Next() {
		var cle Cle
		var scopes string
		var cree string
		if err := rows.Scan(&cle.ID, &cle.UserID, &cle.Name, &scopes, &cree); err != nil {
			return nil, err
		}
		cle.Scopes = strings.Split(scopes, ",")
		cle.Created, _ = time.Parse(time.RFC3339, cree)
		liste = append(liste, cle)
	}
	return liste, rows.Err()
}
