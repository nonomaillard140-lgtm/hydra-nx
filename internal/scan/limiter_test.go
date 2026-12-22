package scan

import (
	"context"
	"testing"
	"time"
)

func acquerir(t *testing.T, l *HostLimiter, hote string) func() {
	t.Helper()
	liberer, err := l.Acquire(context.Background(), hote)
	if err != nil {
		t.Fatalf("acquisition: %v", err)
	}
	return liberer
}

func TestLimiterBloque(t *testing.T) {
	l := NewHostLimiter(1)
	premier := acquerir(t, l, "h")
	bloque := make(chan struct{})
	go func() {
		liberer, _ := l.Acquire(context.Background(), "h")
		liberer()
		close(bloque)
	}()
	select {
	case <-bloque:
		t.Fatal("deux acquisitions simultanees")
	case <-time.After(400 * time.Millisecond):
	}
	premier()
	select {
	case <-bloque:
	case <-time.After(2 * time.Second):
		t.Fatal("toujours bloque apres liberation")
	}
}

func TestLimiterSetLimit(t *testing.T) {
	l := NewHostLimiter(1)
	if l.Limit() != 1 {
		t.Fatalf("limite initiale: %d", l.Limit())
	}
	premier := acquerir(t, l, "h")
	l.SetLimit(3)
	if l.Limit() != 3 {
		t.Fatalf("limite non appliquee: %d", l.Limit())
	}
	for i := 0; i < 3; i++ {
		fait := make(chan func(), 1)
		go func() { fait <- acquerir(t, l, "h") }()
		select {
		case liberer := <-fait:
			defer liberer()
		case <-time.After(2 * time.Second):
			t.Fatalf("bloque a l iteration %d", i)
		}
	}
	premier()
}
