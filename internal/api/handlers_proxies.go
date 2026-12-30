package api

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	xproxy "golang.org/x/net/proxy"
	"hydra/internal/store"
)

// handleProxies liste le pool de proxies.
func (s *Server) handleProxies(w http.ResponseWriter, r *http.Request) {
	liste, err := s.store.Proxies(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, cleanMessage(err))
		return
	}
	writeJSON(w, http.StatusOK, liste)
}

// handleAjouterProxy ajoute un proxy au pool.
func (s *Server) handleAjouterProxy(w http.ResponseWriter, r *http.Request) {
	var requete struct {
		URL   string `json:"url"`
		Label string `json:"label"`
	}
	if !decodeJSON(w, r, &requete) {
		return
	}
	adresse := strings.TrimSpace(requete.URL)
	analyse, err := url.Parse(adresse)
	if err != nil || analyse.Host == "" {
		writeError(w, http.StatusBadRequest, "adresse de proxy invalide")
		return
	}
	switch strings.ToLower(analyse.Scheme) {
	case "http", "https", "socks5", "socks5h":
	default:
		writeError(w, http.StatusBadRequest, "schema de proxy non supporte")
		return
	}
	id, err := s.store.AjouterProxy(r.Context(), adresse, strings.TrimSpace(requete.Label))
	if err != nil {
		writeError(w, http.StatusBadRequest, cleanMessage(err))
		return
	}
	s.scheduler.Scanner().RechargerProxies(r.Context())
	_ = s.store.Audit(r.Context(), currentUser(r.Context()).ID, "proxy.ajout", adresse, store.MarshalJSON(map[string]int64{"id": id}))
	writeJSON(w, http.StatusCreated, map[string]any{"id": id})
}

// handleSupprimerProxy retire un proxy du pool.
func (s *Server) handleSupprimerProxy(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, errInvalidID.Error())
		return
	}
	if err := s.store.SupprimerProxy(r.Context(), id); err != nil {
		writeError(w, http.StatusNotFound, cleanMessage(err))
		return
	}
	s.scheduler.Scanner().RechargerProxies(r.Context())
	_ = s.store.Audit(r.Context(), currentUser(r.Context()).ID, "proxy.suppression", strconv.FormatInt(id, 10), "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleTesterProxy verifie qu un proxy sort reellement.
func (s *Server) handleTesterProxy(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, errInvalidID.Error())
		return
	}
	entree, err := s.store.ProxByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, cleanMessage(err))
		return
	}
	analyse, err := url.Parse(entree.URL)
	if err != nil || analyse.Host == "" {
		writeError(w, http.StatusBadRequest, "adresse de proxy invalide")
		return
	}
	transport := &http.Transport{
		TLSHandshakeTimeout: 8 * time.Second,
		ForceAttemptHTTP2:   true,
	}
	switch strings.ToLower(analyse.Scheme) {
	case "http", "https":
		transport.Proxy = http.ProxyURL(analyse)
	default:
		var authentification *xproxy.Auth
		if analyse.User != nil {
			secret, _ := analyse.User.Password()
			authentification = &xproxy.Auth{User: analyse.User.Username(), Password: secret}
		}
		var dialer xproxy.Dialer
		dialer, err = xproxy.SOCKS5("tcp", analyse.Host, authentification, xproxy.Direct)
		if err != nil {
			writeError(w, http.StatusBadRequest, cleanMessage(err))
			return
		}
		transport.DialContext = func(_ context.Context, reseau, adresse string) (net.Conn, error) {
			return dialer.Dial(reseau, adresse)
		}
	}
	client := &http.Client{Transport: transport, Timeout: 12 * time.Second}
	ctxt, annule := context.WithTimeout(r.Context(), 12*time.Second)
	defer annule()
	requete, err := http.NewRequestWithContext(ctxt, http.MethodGet, "https://api.ipify.org?format=json", nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, cleanMessage(err))
		return
	}
	debut := time.Now()
	reponse, err := client.Do(requete)
	latence := time.Since(debut).Milliseconds()
	if err != nil || reponse.StatusCode != 200 {
		_ = s.store.MajProxy(context.WithoutCancel(r.Context()), id, "echec", latence)
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "latency_ms": latence})
		return
	}
	corps, _ := io.ReadAll(io.LimitReader(reponse.Body, 256))
	reponse.Body.Close()
	_ = s.store.MajProxy(context.WithoutCancel(r.Context()), id, "ok", latence)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "latency_ms": latence, "ip": strings.TrimSpace(string(corps))})
}
