package store

import (
	"context"
	"database/sql"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

func (s *Store) UpsertHit(ctx context.Context, hit Hit) (Hit, error) {
	if hit.SecretHash == "" || hit.Service == "" || hit.Host == "" || hit.Vuln == "" {
		return Hit{}, errors.New("empreinte, service, hôte et vulnérabilité requis")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Hit{}, err
	}
	defer tx.Rollback()
	var existingID int64
	err = tx.QueryRowContext(ctx, "SELECT id FROM hits WHERE secret_hash=? AND service=?", hit.SecretHash, hit.Service).Scan(&existingID)
	if err == nil {
		if _, err := tx.ExecContext(ctx, `UPDATE hits SET crack_id=?,user_id=?,host=?,path=?,vuln=?,secret_redacted=?,secret_enc=?,status=?,points=?,cash_score=?,smtp_usable=?,method=?,last_seen=? WHERE id=?`,
			hit.CrackID, hit.UserID, hit.Host, hit.Path, hit.Vuln, hit.SecretRedacted, hit.SecretEnc, hit.Status, hit.Points, hit.CashScore, hit.SMTPUsable, hit.Method, time.Now().UTC(), existingID); err != nil {
			return Hit{}, err
		}
	} else if errors.Is(err, sql.ErrNoRows) {
		result, err := tx.ExecContext(ctx, `INSERT INTO hits(crack_id,user_id,host,path,vuln,service,secret_redacted,secret_hash,secret_enc,status,points,cash_score,smtp_usable,method)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, hit.CrackID, hit.UserID, hit.Host, hit.Path, hit.Vuln, hit.Service, hit.SecretRedacted, hit.SecretHash, hit.SecretEnc, hit.Status, hit.Points, hit.CashScore, hit.SMTPUsable, hit.Method)
		if err != nil {
			return Hit{}, err
		}
		existingID, _ = result.LastInsertId()
	} else {
		return Hit{}, err
	}
	if err := tx.Commit(); err != nil {
		return Hit{}, err
	}
	return s.HitByID(ctx, existingID, hit.UserID)
}

func scanHit(scanner interface{ Scan(...any) error }) (Hit, error) {
	var h Hit
	var smtp int
	err := scanner.Scan(&h.ID, &h.CrackID, &h.UserID, &h.Host, &h.Path, &h.Vuln, &h.Service, &h.SecretRedacted, &h.SecretHash, &h.SecretEnc, &h.Status, &h.Points, &h.CashScore, &smtp, &h.Method, &h.FirstSeen, &h.LastSeen)
	h.SMTPUsable = smtp != 0
	return h, err
}

const hitColumns = "id,crack_id,user_id,host,path,vuln,service,secret_redacted,secret_hash,secret_enc,status,points,cash_score,smtp_usable,method,first_seen,last_seen"

func (s *Store) HitByID(ctx context.Context, id, userID int64) (Hit, error) {
	h, err := scanHit(s.db.QueryRowContext(ctx, "SELECT "+hitColumns+" FROM hits WHERE id=? AND (?=0 OR user_id=?)", id, userID, userID))
	if errors.Is(err, sql.ErrNoRows) {
		return Hit{}, ErrNotFound
	}
	return h, err
}

func (s *Store) Hits(ctx context.Context, userID int64, service, status, query string, limit int) ([]Hit, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+hitColumns+` FROM hits
WHERE (?=0 OR user_id=?) AND (?='' OR service=?) AND (?='' OR status=?)
AND (?='' OR host LIKE '%'||?||'%' OR path LIKE '%'||?||'%' OR vuln LIKE '%'||?||'%')
ORDER BY cash_score DESC,last_seen DESC LIMIT ?`, userID, userID, service, service, status, status, query, query, query, query, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	hits := make([]Hit, 0)
	for rows.Next() {
		h, err := scanHit(rows)
		if err != nil {
			return nil, err
		}
		hits = append(hits, h)
	}
	return hits, rows.Err()
}

func (s *Store) RecordHitCheck(ctx context.Context, hitID int64, addon, resultJSON string) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO hit_checks(hit_id,addon,result_json) VALUES(?,?,?)", hitID, addon, resultJSON)
	return err
}

// DeleteHit retire une exposition et délie l'historique d'envoi.
func (s *Store) DeleteHit(ctx context.Context, id, userID int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var existe int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(1) FROM hits WHERE id=? AND (?=0 OR user_id=?)", id, userID, userID).Scan(&existe); err != nil {
		return err
	}
	if existe == 0 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, "UPDATE sends SET hit_id=NULL WHERE hit_id=?", id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE mailers SET hit_id=NULL WHERE hit_id=?", id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM hits WHERE id=?", id); err != nil {
		return err
	}
	return tx.Commit()
}

// ClearHits vide la bibliothèque de preuves de l'utilisateur (tous si userID vaut 0).
func (s *Store) ClearHits(ctx context.Context, userID int64) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	const portee = "(?=0 OR user_id=?)"
	if _, err := tx.ExecContext(ctx, "UPDATE sends SET hit_id=NULL WHERE hit_id IN (SELECT id FROM hits WHERE "+portee+")", userID, userID); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE mailers SET hit_id=NULL WHERE hit_id IN (SELECT id FROM hits WHERE "+portee+")", userID, userID); err != nil {
		return 0, err
	}
	result, err := tx.ExecContext(ctx, "DELETE FROM hits WHERE "+portee, userID, userID)
	if err != nil {
		return 0, err
	}
	count, _ := result.RowsAffected()
	return count, tx.Commit()
}

func (s *Store) ExportHitsCSV(ctx context.Context, userID int64, output io.Writer) error {
	hits, err := s.Hits(ctx, userID, "", "", "", 1000)
	if err != nil {
		return err
	}
	writer := csv.NewWriter(output)
	if err := writer.Write([]string{"id", "hote", "chemin", "vulnerabilite", "service", "preuve_redactee", "statut", "points", "priorite", "derniere_observation"}); err != nil {
		return err
	}
	for _, h := range hits {
		if err := writer.Write([]string{strconv.FormatInt(h.ID, 10), h.Host, h.Path, h.Vuln, h.Service, h.SecretRedacted, h.Status, strconv.Itoa(h.Points), strconv.Itoa(h.CashScore), h.LastSeen.Format(time.RFC3339)}); err != nil {
			return err
		}
	}
	writer.Flush()
	return writer.Error()
}

func (s *Store) Dashboard(ctx context.Context, userID int64) (map[string]int64, error) {
	result := make(map[string]int64)
	queries := map[string]string{
		"lists":  "SELECT COUNT(1) FROM lists WHERE ?=0 OR user_id=?",
		"scans":  "SELECT COUNT(1) FROM cracks WHERE ?=0 OR user_id=?",
		"hits":   "SELECT COUNT(1) FROM hits WHERE ?=0 OR user_id=?",
		"active": "SELECT COUNT(1) FROM cracks WHERE (?=0 OR user_id=?) AND status IN ('queued','running')",
	}
	for key, query := range queries {
		var value int64
		if err := s.db.QueryRowContext(ctx, query, userID, userID).Scan(&value); err != nil {
			return nil, err
		}
		result[key] = value
	}
	return result, nil
}

func (s *Store) NotificationConfigs(ctx context.Context, userID int64) ([]Notification, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id,user_id,addon,channel,target,secret_json,enabled FROM notifications WHERE user_id=? ORDER BY id", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Notification, 0)
	for rows.Next() {
		var n Notification
		var enabled int
		if err := rows.Scan(&n.ID, &n.UserID, &n.Addon, &n.Channel, &n.Target, &n.SecretJSON, &enabled); err != nil {
			return nil, err
		}
		n.Enabled = enabled != 0
		out = append(out, n)
	}
	return out, rows.Err()
}

func (s *Store) SaveNotification(ctx context.Context, n Notification) (Notification, error) {
	if n.UserID == 0 || n.Target == "" {
		return Notification{}, errors.New("utilisateur et destination requis")
	}
	switch n.Channel {
	case "telegram", "discord", "webhook", "smtp":
	default:
		return Notification{}, errors.New("canal de notification invalide")
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO notifications(user_id,addon,channel,target,secret_json,enabled) VALUES(?,?,?,?,?,?)
ON CONFLICT(user_id,addon,channel,target) DO UPDATE SET secret_json=excluded.secret_json,enabled=excluded.enabled`, n.UserID, n.Addon, n.Channel, n.Target, n.SecretJSON, n.Enabled)
	if err != nil {
		return Notification{}, err
	}
	configs, err := s.NotificationConfigs(ctx, n.UserID)
	if err != nil {
		return Notification{}, err
	}
	for _, config := range configs {
		if config.Channel == n.Channel && config.Target == n.Target && config.Addon == n.Addon {
			return config, nil
		}
	}
	return Notification{}, ErrNotFound
}

func (s *Store) DeleteNotification(ctx context.Context, id, userID int64) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM notifications WHERE id=? AND user_id=?", id, userID)
	return err
}

func (s *Store) RecordSend(ctx context.Context, send Send) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO sends(hit_id,user_id,transport,from_addr,to_addr,subject,status,error,smtp_host,smtp_port,smtp_user) VALUES(NULLIF(?,0),?,?,?,?,?,?,?,?,?,?)", send.HitID, send.UserID, send.Transport, send.From, send.To, send.Subject, send.Status, send.Error, send.SMTPHost, send.SMTPPort, send.SMTPUser)
	return err
}

func (s *Store) Sends(ctx context.Context, userID int64) ([]Send, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id,COALESCE(hit_id,0),user_id,transport,from_addr,to_addr,subject,status,error,smtp_host,smtp_port,smtp_user,sent_at FROM sends WHERE ?=0 OR user_id=? ORDER BY id DESC LIMIT 200", userID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Send, 0)
	for rows.Next() {
		var item Send
		if err := rows.Scan(&item.ID, &item.HitID, &item.UserID, &item.Transport, &item.From, &item.To, &item.Subject, &item.Status, &item.Error, &item.SMTPHost, &item.SMTPPort, &item.SMTPUser, &item.SentAt); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) Setting(ctx context.Context, key string) (string, error) {
	var value string
	err := s.db.QueryRowContext(ctx, "SELECT value FROM settings WHERE key=?", key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return value, err
}

func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	if len(key) > 100 || len(value) > 8192 || strings.ContainsAny(key, "\r\n") {
		return errors.New("réglage invalide")
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=CURRENT_TIMESTAMP`, key, value)
	return err
}

func (s *Store) Settings(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT key,value FROM settings ORDER BY key")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]string)
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return nil, err
		}
		out[key] = value
	}
	return out, rows.Err()
}

func (s *Store) StringSetting(ctx context.Context, key, fallback string) string {
	value, err := s.Setting(ctx, key)
	if err != nil || strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func (s *Store) HitCountSince(ctx context.Context, since time.Time) (int64, error) {
	var count int64
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(1) FROM hits WHERE last_seen>=?", since).Scan(&count)
	return count, err
}

// HitsByCrack retourne les expositions d'une crack sur un hôte, pour un propriétaire.
// SetHitStatus change le statut d'une preuve.
func (s *Store) SetHitStatus(ctx context.Context, id, userID int64, statut string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE hits SET status=? WHERE id=? AND (?=0 OR user_id=?)", statut, id, userID, userID)
	return err
}

func (s *Store) HitsByCrack(ctx context.Context, userID, crackID int64, host string) ([]Hit, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+hitColumns+` FROM hits
WHERE (?=0 OR user_id=?) AND crack_id=? AND host=? ORDER BY id DESC`, userID, userID, crackID, host)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	hits := make([]Hit, 0)
	for rows.Next() {
		h, err := scanHit(rows)
		if err != nil {
			return nil, err
		}
		hits = append(hits, h)
	}
	return hits, rows.Err()
}

// AcquiertDeploy pose un bail de depot sur l'hote du hit. Sans force, renvoie
// false si un bail encore valide existe deja pour cet hote. Avec force, tous
// les baux de l'hote sont ecrases.
func (s *Store) AcquiertDeploy(ctx context.Context, hitID int64, host, token string, bail time.Duration, force bool) (bool, error) {
	if !force {
		resultat, err := s.db.ExecContext(ctx, `UPDATE hits SET deploying_at=CURRENT_TIMESTAMP, deploying_token=?
WHERE id=? AND NOT EXISTS (
  SELECT 1 FROM hits autre
  WHERE autre.host=? AND autre.deploying_at IS NOT NULL AND autre.deploying_at >= datetime('now', ?))`,
			token, hitID, host, fmt.Sprintf("-%d seconds", int(bail.Seconds())))
		if err != nil {
			return false, err
		}
		modifies, err := resultat.RowsAffected()
		return modifies == 1, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "UPDATE hits SET deploying_at=NULL, deploying_token='' WHERE host=? AND deploying_token<>'' AND deploying_token<>?", host, token); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE hits SET deploying_at=CURRENT_TIMESTAMP, deploying_token=? WHERE id=?", token, hitID); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// LibereDeploy rend le bail, a condition d'en etre le detenteur.
func (s *Store) LibereDeploy(ctx context.Context, token string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE hits SET deploying_at=NULL, deploying_token='' WHERE deploying_token=?", token)
	return err
}

// HitsParStatut compte les preuves d un scan par statut.
func (s *Store) HitsParStatut(ctx context.Context, crackID, userID int64) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT status, COUNT(1) FROM hits WHERE crack_id=? AND (?=0 OR user_id=?) GROUP BY status", crackID, userID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	compte := make(map[string]int)
	for rows.Next() {
		var statut string
		var n int
		if err := rows.Scan(&statut, &n); err != nil {
			return nil, err
		}
		compte[statut] = n
	}
	return compte, rows.Err()
}
