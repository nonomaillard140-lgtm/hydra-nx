package store

import (
	"context"
	"time"
)

// DomainesVus renvoie, parmi les domaines donnes, ceux vus depuis la date indiquee.
func (s *Store) DomainesVus(ctx context.Context, domaines []string, depuis time.Time) ([]string, error) {
	vus := make([]string, 0)
	for _, domaine := range domaines {
		var compte int
		err := s.db.QueryRowContext(ctx, "SELECT COUNT(1) FROM scanned WHERE domain=? AND last_seen>=?", domaine, depuis.Format(time.RFC3339)).Scan(&compte)
		if err != nil {
			return nil, err
		}
		if compte > 0 {
			vus = append(vus, domaine)
		}
	}
	return vus, nil
}

// MarquerVus enregistre les domaines comme vus.
func (s *Store) MarquerVus(ctx context.Context, domaines []string, quand time.Time) error {
	horodatage := quand.Format(time.RFC3339)
	for _, domaine := range domaines {
		_, err := s.db.ExecContext(ctx, `INSERT INTO scanned(domain,first_seen,last_seen,scans) VALUES(?,?,?,1)
ON CONFLICT(domain) DO UPDATE SET last_seen=excluded.last_seen, scans=scans+1`, domaine, horodatage, horodatage)
		if err != nil {
			return err
		}
	}
	return nil
}
