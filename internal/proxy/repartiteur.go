package proxy

import (
	"net/http"
	"sync/atomic"
)

// Repartiteur delegue au pool courant et permet de le remplacer a chaud.
type Repartiteur struct {
	courant atomic.Pointer[Pool]
	Direct  http.RoundTripper
}

// Charger remplace le pool courant, nil signifiant direct.
func (r *Repartiteur) Charger(p *Pool) { r.courant.Store(p) }

// RoundTrip delegue au pool s il y en a un, sinon en direct.
func (r *Repartiteur) RoundTrip(req *http.Request) (*http.Response, error) {
	if p := r.courant.Load(); p != nil {
		return p.RoundTrip(req)
	}
	return r.Direct.RoundTrip(req)
}
