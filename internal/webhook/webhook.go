package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log"
	"net/http"
	"strconv"
	"time"

	"hydra/internal/store"
)

func Signature(secret string, charge []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(charge)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

var reprises = []time.Duration{5 * time.Second, 30 * time.Second, 2 * time.Minute, 10 * time.Minute, time.Hour}

func Boucle(ctx context.Context, st *store.Store) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	client := &http.Client{Timeout: 10 * time.Second}
	tours := 0
	for {
		if err := Passe(ctx, st, client); err != nil {
			log.Printf("webhook: %v", err)
		}
		tours++
		if tours%1800 == 0 {
			if n, err := st.PurgerLivraisons(ctx, time.Now().UTC().Add(-30*24*time.Hour)); err == nil && n > 0 {
				log.Printf("webhook: %d livraisons purgees", n)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func Passe(ctx context.Context, st *store.Store, client *http.Client) error {
	livraisons, err := st.LivraisonsDues(ctx, 20)
	if err != nil {
		return err
	}
	for _, l := range livraisons {
		code, err := envoyer(ctx, client, l)
		if err == nil && code < 300 {
			_ = st.CloreLivraison(ctx, l.ID, "delivered", code, time.Now())
			continue
		}
		if l.Tentatives >= len(reprises) {
			_ = st.CloreLivraison(ctx, l.ID, "failed", code, time.Now())
			continue
		}
		_ = st.CloreLivraison(ctx, l.ID, "pending", code, time.Now().Add(reprises[l.Tentatives]))
	}
	return nil
}

func envoyer(ctx context.Context, client *http.Client, l store.Livraison) (int, error) {
	demande, err := http.NewRequestWithContext(ctx, http.MethodPost, l.Url, bytes.NewReader([]byte(l.Charge)))
	if err != nil {
		return 0, err
	}
	demande.Header.Set("Content-Type", "application/json")
	demande.Header.Set("X-Tiger-Event", l.Evenement)
	demande.Header.Set("X-Tiger-Delivery", strconv.FormatInt(l.ID, 10))
	demande.Header.Set("X-Tiger-Signature", Signature(l.Secret, []byte(l.Charge)))
	reponse, err := client.Do(demande)
	if err != nil {
		return 0, err
	}
	defer reponse.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(reponse.Body, 4096))
	return reponse.StatusCode, nil
}
