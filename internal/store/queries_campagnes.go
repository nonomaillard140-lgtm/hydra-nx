package store

import (
	"context"
	"database/sql"
)

const campagneColumns = "id,user_id,adresse,expediteur,sujet,corps,repetitions,total,envoyes,echecs,statut,cree_le"

func lireCampagne(scan func(...any) error) (Campagne, error) {
	var c Campagne
	err := scan(&c.ID, &c.UserID, &c.Adresse, &c.Expediteur, &c.Sujet, &c.Corps, &c.Repetitions, &c.Total, &c.Envoyes, &c.Echecs, &c.Statut, &c.CreeLe)
	return c, err
}

// CreerCampagne enregistre une campagne à l'état initial.
func (s *Store) CreerCampagne(ctx context.Context, c Campagne) (Campagne, error) {
	resultat, err := s.db.ExecContext(ctx, `INSERT INTO campagnes(user_id,adresse,expediteur,sujet,corps,repetitions,total)
		VALUES(?,?,?,?,?,?,?)`, c.UserID, c.Adresse, c.Expediteur, c.Sujet, c.Corps, c.Repetitions, c.Total)
	if err != nil {
		return Campagne{}, err
	}
	id, err := resultat.LastInsertId()
	if err != nil {
		return Campagne{}, err
	}
	return s.Campagne(ctx, id, c.UserID)
}

// Campagne lit une campagne d'un propriétaire.
func (s *Store) Campagne(ctx context.Context, id, userID int64) (Campagne, error) {
	row := s.db.QueryRowContext(ctx, "SELECT "+campagneColumns+" FROM campagnes WHERE id=? AND (?=0 OR user_id=?)", id, userID, userID)
	c, err := lireCampagne(row.Scan)
	if err == sql.ErrNoRows {
		return Campagne{}, ErrNotFound
	}
	return c, err
}

// Campagnes liste les campagnes d'un utilisateur.
func (s *Store) Campagnes(ctx context.Context, userID int64) ([]Campagne, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+campagneColumns+" FROM campagnes WHERE ?=0 OR user_id=? ORDER BY id DESC LIMIT 50", userID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Campagne, 0)
	for rows.Next() {
		c, err := lireCampagne(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CompterEnvoi incrémente le compteur correspondant.
func (s *Store) CompterEnvoi(ctx context.Context, id int64, reussi bool) error {
	colonne := "echecs"
	if reussi {
		colonne = "envoyes"
	}
	_, err := s.db.ExecContext(ctx, "UPDATE campagnes SET "+colonne+"="+colonne+"+1 WHERE id=?", id)
	return err
}

// StatutCampagne fixe l'état final.
func (s *Store) StatutCampagne(ctx context.Context, id int64, statut string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE campagnes SET statut=? WHERE id=?", statut, id)
	return err
}

// RecordCampagneEnvoi trace un envoi rattaché à une campagne.
func (s *Store) RecordCampagneEnvoi(ctx context.Context, send Send) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO sends(hit_id,campagne_id,user_id,transport,from_addr,to_addr,subject,status,error)
		VALUES(NULLIF(?,0),NULLIF(?,0),?,?,?,?,?,?,?)`, send.HitID, send.CampagneID, send.UserID, send.Transport,
		send.From, send.To, send.Subject, send.Status, send.Error)
	return err
}

// EnvoisCampagne liste les envois d'une campagne.
func (s *Store) EnvoisCampagne(ctx context.Context, id, userID int64) ([]Send, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,COALESCE(hit_id,0),COALESCE(campagne_id,0),user_id,transport,from_addr,to_addr,subject,status,error,sent_at
		FROM sends WHERE campagne_id=? AND (?=0 OR user_id=?) ORDER BY id`, id, userID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Send, 0)
	for rows.Next() {
		var item Send
		if err := rows.Scan(&item.ID, &item.HitID, &item.CampagneID, &item.UserID, &item.Transport, &item.From, &item.To, &item.Subject, &item.Status, &item.Error, &item.SentAt); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}
