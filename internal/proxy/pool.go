// Package proxy repartit les requetes sur un pool de proxies avec rotation
// et repli direct.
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

// Durees de mise a l'ecart: courte apres un echec, longue apres un refus
// d'authentification du proxy lui-meme.
const (
	blocageCourt = 2 * time.Minute
	blocageLong  = time.Hour
	essaisMax    = 3
	delaiProxy   = 3 * time.Second
)

// entree associe une adresse de proxy a son protocole detecte.
type entree struct {
	adresse *url.URL
	http    bool
}

// Pool repartit les hotes sur des proxies sains, avec rotation a l'echec.
type Pool struct {
	mu         sync.Mutex
	entrees    []*entree
	transports map[string]*http.Transport
	parHote    map[string]*entree
	bloques    map[string]time.Time
	direct     *http.Transport
	suivant    int
}

// Nouveau construit un pool depuis une liste separee par des virgules ou des
// retours a la ligne. Les proxies injoignables ou refusant l'authentification
// sont ecartes. Renvoie nil si aucun ne subsiste.
func Nouveau(liste string, direct *http.Transport) *Pool {
	p := &Pool{
		transports: map[string]*http.Transport{},
		parHote:    map[string]*entree{},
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
		majordome, valide := qualifier(adresse)
		if !valide {
			log.Printf("proxy %s ecarte: injoignable ou authentification refusee", adresse.Host)
			continue
		}
		p.entrees = append(p.entrees, &entree{adresse: adresse, http: majordome})
	}
	if len(p.entrees) == 0 {
		return nil
	}
	log.Printf("proxy: %d proxies retenus", len(p.entrees))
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

// qualifier determine le protocole d'un proxy et verifie qu'il repond.
func qualifier(adresse *url.URL) (majordome bool, valide bool) {
	if adresse.Scheme == "http" || adresse.Scheme == "https" {
		return true, sondeHTTP(adresse)
	}
	if sondeSOCKS(adresse) {
		return false, true
	}
	if sondeHTTP(adresse) {
		return true, true
	}
	return false, false
}

func connexion(adresse *url.URL) (net.Conn, bool) {
	conn, err := net.DialTimeout("tcp", adresse.Host, 3*time.Second)
	if err != nil {
		return nil, false
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	return conn, true
}

// sondeHTTP verifie qu'un mandataire repond a une demande CONNECT.
func sondeHTTP(adresse *url.URL) bool {
	conn, ok := connexion(adresse)
	if !ok {
		return false
	}
	defer conn.Close()
	fmt.Fprint(conn, "CONNECT exemple.tld:443 HTTP/1.1\r\nHost: exemple.tld:443\r\n")
	if adresse.User != nil {
		secret, _ := adresse.User.Password()
		jeton := base64.StdEncoding.EncodeToString([]byte(adresse.User.Username() + ":" + secret))
		fmt.Fprintf(conn, "Proxy-Authorization: Basic %s\r\n", jeton)
	}
	fmt.Fprint(conn, "\r\n")
	tampon := make([]byte, 12)
	n, err := conn.Read(tampon)
	if err != nil {
		return false
	}
	return strings.HasPrefix(string(tampon[:n]), "HTTP/")
}

// sondeSOCKS realise la poignee de main et l'authentification SOCKS5.
func sondeSOCKS(adresse *url.URL) bool {
	conn, ok := connexion(adresse)
	if !ok {
		return false
	}
	defer conn.Close()
	methodes := []byte{0x05, 0x01, 0x00}
	if adresse.User != nil {
		methodes = []byte{0x05, 0x02, 0x00, 0x02}
	}
	if _, err := conn.Write(methodes); err != nil {
		return false
	}
	reponse := make([]byte, 2)
	if _, err := io.ReadFull(conn, reponse); err != nil || reponse[0] != 0x05 {
		return false
	}
	switch reponse[1] {
	case 0x00:
		return true
	case 0x02:
		if adresse.User == nil {
			return false
		}
		secret, _ := adresse.User.Password()
		utilisateur := adresse.User.Username()
		if len(utilisateur) > 255 || len(secret) > 255 {
			return false
		}
		paquet := append([]byte{0x01, byte(len(utilisateur))}, utilisateur...)
		paquet = append(paquet, byte(len(secret)))
		paquet = append(paquet, secret...)
		if _, err := conn.Write(paquet); err != nil {
			return false
		}
		retour := make([]byte, 2)
		if _, err := io.ReadFull(conn, retour); err != nil {
			return false
		}
		return retour[1] == 0x00
	}
	return false
}

// RoundTrip essaie jusqu'a trois proxies differents, puis le direct.
func (p *Pool) RoundTrip(req *http.Request) (*http.Response, error) {
	essais := len(p.entrees)
	if essais > essaisMax {
		essais = essaisMax
	}
	for i := 0; i < essais; i++ {
		proxy := p.choisir(req.URL.Host, i > 0)
		if proxy == nil {
			break
		}
		reponse, err := p.transport(proxy).RoundTrip(clone(req))
		if err != nil {
			log.Printf("proxy %s en echec (%v), bascule", proxy.adresse.Host, err)
			p.echec(proxy, blocageCourt)
			continue
		}
		if motif := refus(reponse); motif != "" && i+1 < essais {
			_, _ = io.Copy(io.Discard, io.LimitReader(reponse.Body, 64*1024))
			reponse.Body.Close()
			duree := blocageCourt
			if reponse.StatusCode == http.StatusProxyAuthRequired {
				duree = blocageLong
			}
			log.Printf("proxy %s refuse (%s), bascule", proxy.adresse.Host, motif)
			p.echec(proxy, duree)
			continue
		}
		p.reussite(proxy)
		return reponse, nil
	}
	return p.direct.RoundTrip(clone(req))
}

// refus reconnait une reponse imputable au proxy et non au site.
func refus(reponse *http.Response) string {
	switch reponse.StatusCode {
	case http.StatusProxyAuthRequired:
		return "authentification refusee"
	case http.StatusForbidden, http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusNotAcceptable:
		return fmt.Sprintf("HTTP %d", reponse.StatusCode)
	}
	return ""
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

// choisir renvoie le proxy colle a cet hote; en rotation, un autre proxy sain.
func (p *Pool) choisir(hote string, rotation bool) *entree {
	p.mu.Lock()
	defer p.mu.Unlock()
	actuel := p.parHote[hote]
	if actuel != nil && !rotation && !p.bloque(actuel) {
		return actuel
	}
	for i := 0; i < len(p.entrees); i++ {
		candidat := p.entrees[(p.suivant+i)%len(p.entrees)]
		if p.bloque(candidat) || candidat == actuel {
			continue
		}
		p.suivant = (p.suivant + i + 1) % len(p.entrees)
		p.parHote[hote] = candidat
		log.Printf("proxy: %s via %s", hote, candidat.adresse.Host)
		return candidat
	}
	if actuel != nil && !p.bloque(actuel) {
		return actuel
	}
	return nil
}

func (p *Pool) bloque(proxy *entree) bool {
	fin, ok := p.bloques[proxy.adresse.String()]
	return ok && time.Now().Before(fin)
}

// reussite ne leve pas un blocage en cours : un proxy qui flappe resterait
// sinon reessaye a chaque requete. Le blocage expire de lui-meme.
func (p *Pool) reussite(proxy *entree) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if fin, ok := p.bloques[proxy.adresse.String()]; ok && time.Now().After(fin) {
		delete(p.bloques, proxy.adresse.String())
	}
}

func (p *Pool) echec(proxy *entree, duree time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.bloques[proxy.adresse.String()] = time.Now().Add(duree)
	for hote, colle := range p.parHote {
		if colle == proxy {
			delete(p.parHote, hote)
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
		construit.DialContext = (&net.Dialer{Timeout: delaiProxy, KeepAlive: 30 * time.Second}).DialContext
	} else {
		construit.Proxy = nil
		var auth *xproxy.Auth
		if proxy.adresse.User != nil {
			secret, _ := proxy.adresse.User.Password()
			auth = &xproxy.Auth{User: proxy.adresse.User.Username(), Password: secret}
		}
		dialeur, err := xproxy.SOCKS5("tcp", proxy.adresse.Host, auth, &net.Dialer{Timeout: delaiProxy, KeepAlive: 30 * time.Second})
		if err == nil {
			construit.DialContext = func(ctx context.Context, reseau, adresse string) (net.Conn, error) {
				type resultat struct {
					conn net.Conn
					err  error
				}
				canal := make(chan resultat, 1)
				go func() {
					conn, err := dialeur.Dial(reseau, adresse)
					canal <- resultat{conn, err}
				}()
				select {
				case r := <-canal:
					return r.conn, r.err
				case <-time.After(delaiProxy):
					return nil, fmt.Errorf("proxy: connexion au-dela de %s", delaiProxy)
				}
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
