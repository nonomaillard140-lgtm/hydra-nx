package store

import (
	"context"
	"errors"
	"strings"
	"time"
)

// Proxy est un proxy sortant du pool.
type Proxy struct {
	ID           int64      `json:"id"`
	URL          string     `json:"url"`
	Label        string     `json:"label"`
	Actif        bool       `json:"actif"`
	Etat         string     `json:"etat"`
	LatenceMS    int64      `json:"latency_ms"`
	DernierEssai *time.Time `json:"last_check_at"`
	CreeLe       time.Time  `json:"created_at"`
}

// Proxies liste le pool.
func (s *Store) Proxies(ctx context.Context) ([]Proxy, error) {
	lignes, err := s.db.QueryContext(ctx, "SELECT id,url,label,actif,etat,latence_ms,dernier_essai,cree_le FROM proxies ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer lignes.Close()
	var out []Proxy
	for lignes.Next() {
		var p Proxy
		if err := lignes.Scan(&p.ID, &p.URL, &p.Label, &p.Actif, &p.Etat, &p.LatenceMS, &p.DernierEssai, &p.CreeLe); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, lignes.Err()
}

// ProxiesActifs renvoie les proxies actifs sous forme de liste brute.
func (s *Store) ProxiesActifs(ctx context.Context) (string, error) {
	lignes, err := s.db.QueryContext(ctx, "SELECT url FROM proxies WHERE actif=1 ORDER BY id")
	if err != nil {
		return "", err
	}
	defer lignes.Close()
	var urls []string
	for lignes.Next() {
		var u string
		if err := lignes.Scan(&u); err != nil {
			return "", err
		}
		urls = append(urls, u)
	}
	return strings.Join(urls, ","), lignes.Err()
}

// AjouterProxy insere un proxy.
func (s *Store) AjouterProxy(ctx context.Context, adresse, label string) (int64, error) {
	resultat, err := s.db.ExecContext(ctx, "INSERT OR IGNORE INTO proxies(url,label) VALUES(?,?)", adresse, label)
	if err != nil {
		return 0, err
	}
	if n, _ := resultat.RowsAffected(); n == 0 {
		return 0, errors.New("proxy deja present")
	}
	return resultat.LastInsertId()
}

// SupprimerProxy retire un proxy.
func (s *Store) SupprimerProxy(ctx context.Context, id int64) error {
	resultat, err := s.db.ExecContext(ctx, "DELETE FROM proxies WHERE id=?", id)
	if err != nil {
		return err
	}
	if n, _ := resultat.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// MajProxy note l etat et la latence d un essai.
func (s *Store) MajProxy(ctx context.Context, id int64, etat string, latenceMS int64) error {
	_, err := s.db.ExecContext(ctx, "UPDATE proxies SET etat=?,latence_ms=?,dernier_essai=? WHERE id=?", etat, latenceMS, time.Now().UTC(), id)
	return err
}

// ProxByID renvoie un proxy.
func (s *Store) ProxByID(ctx context.Context, id int64) (Proxy, error) {
    var p Proxy
    err := s.db.QueryRowContext(ctx, "SELECT id,url,label,actif,etat,latence_ms,dernier_essai,cree_le FROM proxies WHERE id=?", id).
        Scan(&p.ID, &p.URL, &p.Label, &p.Actif, &p.Etat, &p.LatenceMS, &p.DernierEssai, &p.CreeLe)
    if err != nil {
        return Proxy{}, ErrNotFound
    }
    return p, nil
}
