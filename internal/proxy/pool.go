// Package proxy repartit les requetes sur un pool de proxies avec repli direct.
package proxy

import (
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// echecsMax et blocage bornent la mise a l'ecart d'un proxy defaillant.
const (
	echecsMax = 3
	blocage   = 10 * time.Minute
)

// Pool choisit un proxy collant par hote et retombe en direct en cas d'echec.
type Pool struct {
	mu         sync.Mutex
	proxies    []*url.URL
	transports map[string]*http.Transport
	parHote    map[string]*url.URL
	echecs     map[string]int
	bloques    map[string]time.Time
	direct     *http.Transport
	suivant    int
}

// Nouveau construit un pool depuis une liste separee par des virgules ou des
// retours a la ligne. Renvoie nil si la liste est vide.
func Nouveau(liste string, direct *http.Transport) *Pool {
	p := &Pool{
		transports: map[string]*http.Transport{},
		parHote:    map[string]*url.URL{},
		echecs:     map[string]int{},
		bloques:    map[string]time.Time{},
		direct:     direct,
	}
	for _, brut := range strings.FieldsFunc(liste, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == ' ' || r == '\t'
	}) {
		adresse, err := url.Parse(strings.TrimSpace(brut))
		if err != nil || adresse.Host == "" {
			continue
		}
		if adresse.Scheme == "" {
			adresse.Scheme = "http"
		}
		p.proxies = append(p.proxies, adresse)
	}
	if len(p.proxies) == 0 {
		return nil
	}
	return p
}

// RoundTrip passe par un proxy, puis en direct si le proxy echoue.
func (p *Pool) RoundTrip(req *http.Request) (*http.Response, error) {
	proxy := p.choisir(req.URL.Host)
	if proxy == nil {
		return p.direct.RoundTrip(clone(req))
	}
	reponse, err := p.transport(proxy).RoundTrip(clone(req))
	if err == nil {
		p.reussite(proxy)
		return reponse, nil
	}
	p.echec(proxy)
	return p.direct.RoundTrip(clone(req))
}

func clone(req *http.Request) *http.Request {
	copie := req.Clone(req.Context())
	if req.GetBody != nil {
		if corps, err := req.GetBody(); err == nil {
			copie.Body = corps
		}
	}
	return copie
}

// choisir renvoie le proxy colle a cet hote, sinon le prochain disponible.
func (p *Pool) choisir(hote string) *url.URL {
	p.mu.Lock()
	defer p.mu.Unlock()
	if proxy, ok := p.parHote[hote]; ok && !p.bloque(proxy) {
		return proxy
	}
	for i := 0; i < len(p.proxies); i++ {
		candidat := p.proxies[(p.suivant+i)%len(p.proxies)]
		if p.bloque(candidat) {
			continue
		}
		p.suivant = (p.suivant + i + 1) % len(p.proxies)
		p.parHote[hote] = candidat
		return candidat
	}
	return nil
}

func (p *Pool) bloque(proxy *url.URL) bool {
	fin, ok := p.bloques[proxy.String()]
	return ok && time.Now().Before(fin)
}

func (p *Pool) reussite(proxy *url.URL) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.echecs[proxy.String()] = 0
}

func (p *Pool) echec(proxy *url.URL) {
	p.mu.Lock()
	defer p.mu.Unlock()
	cle := proxy.String()
	p.echecs[cle]++
	if p.echecs[cle] >= echecsMax {
		p.bloques[cle] = time.Now().Add(blocage)
		p.echecs[cle] = 0
		for hote, colle := range p.parHote {
			if colle == proxy {
				delete(p.parHote, hote)
			}
		}
	}
}

func (p *Pool) transport(proxy *url.URL) *http.Transport {
	p.mu.Lock()
	defer p.mu.Unlock()
	cle := proxy.String()
	if existant, ok := p.transports[cle]; ok {
		return existant
	}
	construit := p.direct.Clone()
	construit.Proxy = http.ProxyURL(proxy)
	p.transports[cle] = construit
	return construit
}

// Proxies renvoie le nombre de proxies retenus.
func (p *Pool) Proxies() int {
	return len(p.proxies)
}
