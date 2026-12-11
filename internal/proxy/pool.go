// Package proxy repartit les requetes sur un pool de proxies avec repli direct.
package proxy

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	xproxy "golang.org/x/net/proxy"
)

// echecsMax et blocage bornent la mise a l'ecart d'un proxy defaillant.
const (
	echecsMax = 3
	blocage   = 10 * time.Minute
)

// entree associe une adresse de proxy a son protocole detecte.
type entree struct {
	adresse *url.URL
	http    bool
}

// Pool choisit un proxy collant par hote et retombe en direct en cas d'echec.
type Pool struct {
	mu         sync.Mutex
	entrees    []*entree
	transports map[string]*http.Transport
	parHote    map[string]*entree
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
		parHote:    map[string]*entree{},
		echecs:     map[string]int{},
		bloques:    map[string]time.Time{},
		direct:     direct,
	}
	for _, brut := range strings.FieldsFunc(liste, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == ' ' || r == '\t'
	}) {
		adresse := analyser(brut)
		if adresse == nil {
			continue
		}
		p.entrees = append(p.entrees, &entree{adresse: adresse, http: detecter(adresse)})
	}
	if len(p.entrees) == 0 {
		return nil
	}
	return p
}

// analyser accepte une URL complete ou la forme hote:port:utilisateur:secret.
// La forme courte est supposee SOCKS5, sauf prefixe explicite.
func analyser(brut string) *url.URL {
	brut = strings.TrimSpace(brut)
	if brut == "" {
		return nil
	}
	if strings.Contains(brut, "://") {
		adresse, err := url.Parse(brut)
		if err != nil || adresse.Host == "" {
			return nil
		}
		return adresse
	}
	parties := strings.Split(brut, ":")
	switch len(parties) {
	case 2:
		return &url.URL{Scheme: "socks5", Host: brut}
	case 4:
		return &url.URL{Scheme: "socks5", Host: parties[0] + ":" + parties[1], User: url.UserPassword(parties[2], parties[3])}
	}
	return nil
}

// detecter distingue un mandataire HTTP d'un serveur SOCKS5 en observant le
// premier octet de reponse a une tentative CONNECT.
func detecter(adresse *url.URL) bool {
	if adresse.Scheme == "http" || adresse.Scheme == "https" {
		return true
	}
	conn, err := net.DialTimeout("tcp", adresse.Host, 3*time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	fmt.Fprint(conn, "CONNECT exemple.tld:443 HTTP/1.1\r\nHost: exemple.tld:443\r\n")
	if adresse.User != nil {
		secret, _ := adresse.User.Password()
		jeton := base64.StdEncoding.EncodeToString([]byte(adresse.User.Username() + ":" + secret))
		fmt.Fprintf(conn, "Proxy-Authorization: Basic %s\r\n", jeton)
	}
	fmt.Fprint(conn, "\r\n")
	tampon := make([]byte, 1)
	if _, err := io.ReadFull(conn, tampon); err != nil {
		return false
	}
	return tampon[0] == 'H'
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
	log.Printf("proxy %s en echec (%v), repli direct", proxy.adresse.Host, err)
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
func (p *Pool) choisir(hote string) *entree {
	p.mu.Lock()
	defer p.mu.Unlock()
	if proxy, ok := p.parHote[hote]; ok && !p.bloque(proxy) {
		return proxy
	}
	for i := 0; i < len(p.entrees); i++ {
		candidat := p.entrees[(p.suivant+i)%len(p.entrees)]
		if p.bloque(candidat) {
			continue
		}
		p.suivant = (p.suivant + i + 1) % len(p.entrees)
		p.parHote[hote] = candidat
		log.Printf("proxy: %s via %s", hote, candidat.adresse.Host)
		return candidat
	}
	return nil
}

func (p *Pool) bloque(proxy *entree) bool {
	fin, ok := p.bloques[proxy.adresse.String()]
	return ok && time.Now().Before(fin)
}

func (p *Pool) reussite(proxy *entree) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.echecs[proxy.adresse.String()] = 0
}

func (p *Pool) echec(proxy *entree) {
	p.mu.Lock()
	defer p.mu.Unlock()
	cle := proxy.adresse.String()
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

func (p *Pool) transport(proxy *entree) *http.Transport {
	p.mu.Lock()
	defer p.mu.Unlock()
	cle := proxy.adresse.String()
	if existant, ok := p.transports[cle]; ok {
		return existant
	}
	construit := p.direct.Clone()
	if proxy.http {
		construit.Proxy = http.ProxyURL(proxy.adresse)
	} else {
		construit.Proxy = nil
		var auth *xproxy.Auth
		if proxy.adresse.User != nil {
			secret, _ := proxy.adresse.User.Password()
			auth = &xproxy.Auth{User: proxy.adresse.User.Username(), Password: secret}
		}
		dialeur, err := xproxy.SOCKS5("tcp", proxy.adresse.Host, auth, &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second})
		if err == nil {
			construit.DialContext = func(ctx context.Context, reseau, adresse string) (net.Conn, error) {
				return dialeur.Dial(reseau, adresse)
			}
		}
	}
	p.transports[cle] = construit
	return construit
}

// Proxies renvoie le nombre de proxies retenus.
func (p *Pool) Proxies() int {
	return len(p.entrees)
}
