package scan

import (
	"context"
	"testing"

	"hydra/internal/store"
)

func TestSchedulerRegler(t *testing.T) {
	st, err := store.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, arret := context.WithCancel(context.Background())
	defer arret()
	s := NewScheduler(st, 2, 2, 2)
	s.Start(ctx)
	if s.Workers() != 2 {
		t.Fatalf("workers initiaux: %d", s.Workers())
	}
	s.Regler(5, 9)
	if s.Workers() != 5 || s.LimiteHote() != 9 {
		t.Fatalf("montee: %d %d", s.Workers(), s.LimiteHote())
	}
	s.Regler(1, 3)
	if s.Workers() != 1 || s.LimiteHote() != 3 {
		t.Fatalf("descente: %d %d", s.Workers(), s.LimiteHote())
	}
	s.Stop()
}
