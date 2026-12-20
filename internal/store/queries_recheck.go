package store

import (
	"context"
	"time"
)

// HitsARevalider renvoie les preuves brutes et les preuves valides perimees.
func (s *Store) HitsARevalider(ctx context.Context, limite int, avant time.Time) ([]Hit, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+hitColumns+` FROM hits
WHERE status IN ('raw','detected') OR (status='valid' AND (rechecked_at IS NULL OR rechecked_at < ?))
ORDER BY COALESCE(rechecked_at,'') ASC LIMIT ?`, avant.Format(time.RFC3339), limite)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	preuves := make([]Hit, 0)
	for rows.Next() {
		h, err := scanHit(rows)
		if err != nil {
			return nil, err
		}
		preuves = append(preuves, h)
	}
	return preuves, rows.Err()
}

// MarquerRecheck enregistre le verdict d'une revalidation.
func (s *Store) MarquerRecheck(ctx context.Context, id int64, statut string, quand time.Time) error {
	_, err := s.db.ExecContext(ctx, "UPDATE hits SET status=?, rechecked_at=? WHERE id=?", statut, quand.Format(time.RFC3339), id)
	return err
}
