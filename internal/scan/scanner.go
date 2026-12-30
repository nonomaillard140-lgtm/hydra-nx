package scan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"hydra/internal/addons"
	"hydra/internal/aicheck"
	"hydra/internal/ajs"
	"hydra/internal/awscheck"
	"hydra/internal/azurecheck"
	"hydra/internal/brevocheck"
	"hydra/internal/cpanel"
	"hydra/internal/extract"
	"hydra/internal/ftp"
	"hydra/internal/fuzz"
	"hydra/internal/ggb"
	"hydra/internal/jsintel"
	"hydra/internal/mailchimpcheck"
	"hydra/internal/mailguncheck"
	"hydra/internal/mailjetcheck"
	"hydra/internal/mandrillcheck"
	"hydra/internal/nvca"
	"hydra/internal/o365check"
	"hydra/internal/pma"
	"hydra/internal/postmarkcheck"
	"hydra/internal/proxy"
	"hydra/internal/r2s"
	"hydra/internal/score"
	"hydra/internal/sparkpostcheck"
	"hydra/internal/store"
	"hydra/internal/stripecheck"
	"hydra/internal/subdomains"
	"hydra/internal/tlsfp"
	"hydra/internal/uafr"
	"hydra/internal/upload"
)

type Scanner struct {
	store       *store.Store
	client      *http.Client
	clientFP    *http.Client
	clientLong  *http.Client
	repartiteur *proxy.Repartiteur
	transport   *http.Transport
	limiter     *HostLimiter
	addons      *addons.Registry
	OnHit       func(store.Hit)
}

type Stats struct {
	mu        sync.Mutex
	Targets   int               `json:"targets"`
	Repos     int               `json:"repos"`
	Files     int               `json:"files"`
	Requests  int               `json:"requests"`
	Divergent int               `json:"divergent"`
	Hits      int               `json:"hits"`
	Endpoints int               `json:"endpoints"`
	Errors    int               `json:"errors"`
	Vecteurs  map[string]string `json:"vecteurs,omitempty"`
	Phases    map[string]int64  `json:"phases_ms,omitempty"`
}

func (s *Stats) IncRequests()  { s.mu.Lock(); s.Requests++; s.mu.Unlock() }
func (s *Stats) IncErrors()    { s.mu.Lock(); s.Errors++; s.mu.Unlock() }
func (s *Stats) IncDivergent() { s.mu.Lock(); s.Divergent++; s.mu.Unlock() }
func (s *Stats) IncRepos()     { s.mu.Lock(); s.Repos++; s.mu.Unlock() }
func (s *Stats) IncFiles()     { s.mu.Lock(); s.Files++; s.mu.Unlock() }
func (s *Stats) IncHits(n int) { s.mu.Lock(); s.Hits += n; s.mu.Unlock() }

func (s *Stats) IncEndpoints(n int) { s.mu.Lock(); s.Endpoints += n; s.mu.Unlock() }

// Noter conserve le resultat d'une sonde de vecteur, lisible dans le rapport.
func (s *Stats) Noter(vecteur, resultat string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Vecteurs == nil {
		s.Vecteurs = map[string]string{}
	}
	s.Vecteurs[vecteur] = resultat
}

func (s *Stats) SetTargets(n int) { s.mu.Lock(); s.Targets = n; s.mu.Unlock() }

// MarshalJSON serialise les compteurs en prenant le verrou : une ecriture
// concurrente (IncRequests, IncHits, ...) ne peut plus etre lue a moitie.
func (s *Stats) MarshalJSON() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	type sansVerrou Stats
	return json.Marshal((*sansVerrou)(s))
}

func NewScanner(st *store.Store, timeout time.Duration, hostLimit int) *Scanner {
	transport := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		DialContext:         (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout: timeout,
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     60 * time.Second,
		ForceAttemptHTTP2:   true,
	}
	repli := func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return errors.New("trop de redirections")
		}
		premier := strings.ToLower(via[0].URL.Hostname())
		suivant := strings.ToLower(req.URL.Hostname())
		if !strings.EqualFold(suivant, premier) && !strings.HasSuffix(suivant, "."+premier) && !strings.HasSuffix(premier, "."+suivant) {
			return errors.New("redirection hors de la cible autorisée refusée")
		}
		return nil
	}
	repartiteur := &proxy.Repartiteur{Direct: transport}
	repartiteur.Charger(proxy.Nouveau(listeProxies(context.Background(), st), transport))
	acheminement := http.RoundTripper(repartiteur)
	client := &http.Client{Transport: acheminement, Timeout: timeout + 5*time.Second, CheckRedirect: repli}
	empreinte := transport.Clone()
	empreinte.DialTLSContext = tlsfp.Dial
	clientFP := &http.Client{Transport: empreinte, Timeout: timeout + 5*time.Second, CheckRedirect: repli}
	clientLong := &http.Client{Transport: acheminement, CheckRedirect: repli}
	pma.Client = client
	pma.ReglerIdentifiants(st.StringSetting(context.Background(), "sql_identifiants", ""))
	return &Scanner{store: st, client: client, clientFP: clientFP, clientLong: clientLong, repartiteur: repartiteur, transport: transport, limiter: NewHostLimiter(hostLimit), addons: addons.NewRegistry()}
}

func (s *Scanner) RunCrack(ctx context.Context, crackID int64) error {
	crack, err := s.store.CrackByID(ctx, crackID, 0)
	if err != nil {
		return err
	}
	if crack.Status == "cancelled" {
		return nil
	}
	list, err := s.store.ListByID(ctx, crack.ListID, 0)
	if err != nil {
		return err
	}
	pathConfig, err := s.store.PathByID(ctx, crack.PathID, 0)
	if err != nil {
		return err
	}
	if !list.Authorized || !crack.Confirmed {
		return errors.New("périmètre sans autorisation confirmée")
	}
	cibles := list.Items
	stats := Stats{}
	stats.SetTargets(len(cibles))
	_ = s.store.SetCrackStatus(ctx, crack.ID, "running", store.MarshalJSON(&stats))
	if s.store.StringSetting(ctx, "subdomains", "false") == "true" {
		fin := stats.Phase("sousdomaines")
		cibles = s.etendre(ctx, cibles, &stats)
		fin()
		stats.SetTargets(len(cibles))
		_ = s.store.SetCrackStatus(ctx, crack.ID, "running", store.MarshalJSON(&stats))
	}
	paralleles := s.paralleles(ctx)
	sem := make(chan struct{}, paralleles)
	var attente sync.WaitGroup
	var verrou sync.Mutex
	for _, target := range cibles {
		if err := ctx.Err(); err != nil {
			_ = s.store.SetCrackStatus(ctx, crack.ID, "cancelled", store.MarshalJSON(&stats))
			attente.Wait()
			return err
		}
		attente.Add(1)
		sem <- struct{}{}
		go func(cible string) {
			defer attente.Done()
			defer func() { <-sem }()
			s.scanTarget(ctx, crack, cible, pathConfig, &stats)
			verrou.Lock()
			_ = s.store.SetCrackStatus(ctx, crack.ID, "running", store.MarshalJSON(&stats))
			verrou.Unlock()
		}(target)
	}
	attente.Wait()
	_ = s.store.MarquerVus(context.WithoutCancel(ctx), list.Items, time.Now().UTC())
	return s.store.SetCrackStatus(context.WithoutCancel(ctx), crack.ID, "completed", store.MarshalJSON(&stats))
}

// paralleles borne les cibles traitées simultanément dans un scan.
// entier lit un reglage numerique avec repli.
func (s *Scanner) entier(ctx context.Context, cle string, defaut int) int {
	valeur, err := strconv.Atoi(s.store.StringSetting(ctx, cle, ""))
	if err != nil || valeur <= 0 {
		return defaut
	}
	return valeur
}

func (s *Scanner) paralleles(ctx context.Context) int {
	valeur, _ := strconv.Atoi(s.store.StringSetting(ctx, "target_workers", "4"))
	if valeur < 1 {
		valeur = 1
	}
	if valeur > 8 {
		valeur = 8
	}
	return valeur
}

// MaxSousDomaines borne l'ajout total de cibles par scan.
const MaxSousDomaines = 30

// etendre ajoute les sous-domaines découverts par le journal de transparence.
func (s *Scanner) etendre(ctx context.Context, cibles []string, stats *Stats) []string {
	out := append([]string{}, cibles...)
	vus := make(map[string]bool, len(cibles))
	for _, cible := range cibles {
		vus[strings.ToLower(cible)] = true
	}
	var domaines []string
	for _, cible := range cibles {
		if _, depot := ggb.Parse(cible); depot || !subdomains.DomaineNu(cible) {
			continue
		}
		domaines = append(domaines, cible)
	}
	trouves := make([][]string, len(domaines))
	var attente sync.WaitGroup
	for i, domaine := range domaines {
		attente.Add(1)
		go func(i int, domaine string) {
			defer attente.Done()
			trouves[i] = s.sousDomaines(ctx, domaine, stats)
		}(i, domaine)
	}
	attente.Wait()
	var candidats []string
	for _, liste := range trouves {
		for _, sous := range liste {
			cle := strings.ToLower(sous)
			if vus[cle] {
				continue
			}
			vus[cle] = true
			candidats = append(candidats, sous)
		}
	}
	valides := make([]bool, len(candidats))
	sem := make(chan struct{}, 8)
	var resolution sync.WaitGroup
	for i, candidat := range candidats {
		if ctx.Err() != nil {
			break
		}
		resolution.Add(1)
		sem <- struct{}{}
		go func(i int, candidat string) {
			defer resolution.Done()
			defer func() { <-sem }()
			valides[i] = resout(ctx, candidat)
		}(i, candidat)
	}
	resolution.Wait()
	for i, candidat := range candidats {
		if valides[i] && len(out)-len(cibles) < MaxSousDomaines {
			out = append(out, candidat)
		}
	}
	return out
}

// resout indique si un hote resout en DNS.
func resout(ctx context.Context, hote string) bool {
	verif, annule := context.WithTimeout(ctx, 2*time.Second)
	defer annule()
	_, err := net.DefaultResolver.LookupHost(verif, hote)
	return err == nil
}

// cacheSous memorise les sous-domaines par domaine pendant dix minutes.
var cacheSous = struct {
	sync.Mutex
	m map[string]entreeSous
}{m: make(map[string]entreeSous)}

type entreeSous struct {
	liste []string
	fin   time.Time
}

func sousEnCache(domaine string) ([]string, bool) {
	cacheSous.Lock()
	defer cacheSous.Unlock()
	entree, ok := cacheSous.m[domaine]
	if !ok || time.Now().After(entree.fin) {
		return nil, false
	}
	return entree.liste, true
}

func memoriserSous(domaine string, liste []string) {
	cacheSous.Lock()
	cacheSous.m[domaine] = entreeSous{liste: liste, fin: time.Now().Add(10 * time.Minute)}
	cacheSous.Unlock()
}

// sousDomaines interroge les sources, avec cache et budget court.
func (s *Scanner) sousDomaines(ctx context.Context, domaine string, stats *Stats) []string {
	if liste, ok := sousEnCache(domaine); ok {
		return liste
	}
	ctxt, annule := context.WithTimeout(ctx, 1200*time.Millisecond)
	defer annule()
	liste, valide := s.moissonner(ctxt, domaine, stats, false)
	if !valide {
		s.rafraichir(ctx, domaine)
		return nil
	}
	memoriserSous(domaine, liste)
	return liste
}

var enRafraichissement = struct {
	sync.Mutex
	m map[string]bool
}{m: make(map[string]bool)}

// rafraichir remplit le cache en tache de fond, sans doublon.
func (s *Scanner) rafraichir(ctx context.Context, domaine string) {
	enRafraichissement.Lock()
	if enRafraichissement.m[domaine] {
		enRafraichissement.Unlock()
		return
	}
	enRafraichissement.m[domaine] = true
	enRafraichissement.Unlock()
	go func() {
		defer func() {
			enRafraichissement.Lock()
			delete(enRafraichissement.m, domaine)
			enRafraichissement.Unlock()
		}()
		ctxt, annule := context.WithTimeout(context.WithoutCancel(ctx), 75*time.Second)
		defer annule()
		if liste, valide := s.moissonner(ctxt, domaine, nil, true); valide {
			memoriserSous(domaine, liste)
		}
	}()
}

func (s *Scanner) sourceCrt(ctx context.Context, domaine string) ([]string, bool) {
	response, err := s.getLimite(ctx, "https://crt.sh/?q=%25."+url.QueryEscape(domaine)+"&output=json", 12*1024*1024)
	if err != nil || response.Status != 200 {
		return nil, false
	}
	return subdomains.Extraire(response.Body, domaine), true
}

func (s *Scanner) sourceCertspotter(ctx context.Context, domaine string) ([]string, bool) {
	response, err := s.getLimite(ctx, "https://api.certspotter.com/v1/issuances?domain="+url.QueryEscape(domaine)+"&include_subdomains=true&expand=dns_names", 8*1024*1024)
	if err != nil || response.Status != 200 {
		return nil, false
	}
	var lots []struct {
		DNSNames []string `json:"dns_names"`
	}
	if json.Unmarshal(response.Body, &lots) != nil {
		return nil, false
	}
	suffixe := "." + strings.ToLower(domaine)
	var out []string
	for _, lot := range lots {
		for _, nom := range lot.DNSNames {
			if strings.HasSuffix(strings.ToLower(nom), suffixe) {
				out = append(out, nom)
			}
		}
	}
	return out, true
}

func (s *Scanner) sourceHackertarget(ctx context.Context, domaine string) ([]string, bool) {
	response, err := s.getLimite(ctx, "https://api.hackertarget.com/hostsearch/?q="+url.QueryEscape(domaine), 4*1024*1024)
	if err != nil || response.Status != 200 {
		return nil, false
	}
	suffixe := strings.ToLower(domaine)
	var out []string
	for _, ligne := range strings.Split(string(response.Body), "\n") {
		hote := strings.TrimSpace(strings.SplitN(ligne, ",", 2)[0])
		if hote != "" && strings.HasSuffix(strings.ToLower(hote), suffixe) {
			out = append(out, hote)
		}
	}
	return out, true
}

// moissonner interroge les sources en parallele et fusionne les hotes.
func (s *Scanner) moissonner(ctx context.Context, domaine string, stats *Stats, complet bool) ([]string, bool) {
	sources := []func(context.Context, string) ([]string, bool){s.sourceCrt, s.sourceCertspotter}
	if complet {
		sources = append(sources, s.sourceHackertarget)
	}
	resultats := make([][]string, len(sources))
	valides := make([]bool, len(sources))
	var attente sync.WaitGroup
	for i, source := range sources {
		attente.Add(1)
		go func(i int, source func(context.Context, string) ([]string, bool)) {
			defer attente.Done()
			if stats != nil {
				stats.IncRequests()
			}
			resultats[i], valides[i] = source(ctx, domaine)
		}(i, source)
	}
	attente.Wait()
	vus := make(map[string]bool)
	var out []string
	auMoinsUn := false
	for i := range sources {
		if !valides[i] {
			continue
		}
		auMoinsUn = true
		for _, hote := range resultats[i] {
			hote = strings.ToLower(strings.TrimSuffix(hote, "."))
			if hote == "" || vus[hote] {
				continue
			}
			vus[hote] = true
			out = append(out, hote)
		}
	}
	return out, auMoinsUn
}

// scanTarget analyse une cible.
func (s *Scanner) scanTarget(ctx context.Context, crack store.Crack, target string, pathConfig store.Path, stats *Stats) {
	if s.store.StringSetting(ctx, "ggb", "false") == "true" {
		if repo, ok := ggb.Parse(target); ok {
			s.scanRepo(ctx, crack, target, repo, stats)
			return
		}
	}
	finBaseline := stats.Phase("baseline")
	base, baseline, err := s.baseline(ctx, target)
	finBaseline()
	if err != nil {
		stats.IncErrors()
		return
	}
	var phases sync.WaitGroup
	partagee := &pagePartagee{}
	phases.Add(4)
	go func() {
		defer phases.Done()
		finJS := stats.Phase("js")
		s.jsIntel(ctx, crack, base, target, stats, partagee)
		finJS()
	}()
	go func() {
		defer phases.Done()
		finDecouverte := stats.Phase("decouverte")
		s.decouvrirVecteurs(ctx, crack, target, base, stats, &budgetRequetes{max: s.entier(ctx, "requests_max", 400)}, partagee)
		finDecouverte()
	}()
	go func() {
		defer phases.Done()
		finNVCA := stats.Phase("nvca")
		if s.store.StringSetting(ctx, "nvca", "false") == "true" {
			s.probeNVCA(ctx, crack, base, target, stats)
		}
		finNVCA()
	}()
	go func() {
		defer phases.Done()
		s.probeVariantes(ctx, crack, target, pathConfig, base, baseline, stats)
	}()
	phases.Wait()
}

// MaxVariants borne le nombre de formes testées par sonde.
const MaxVariants = 24

// mergeVariants réunit les variantes calculées et celles stockées, sans doublon.
func mergeVariants(calculated, stored []string) []string {
	seen := make(map[string]struct{}, len(calculated)+len(stored))
	out := make([]string, 0, len(calculated)+len(stored))
	for _, list := range [][]string{calculated, stored} {
		for _, variant := range list {
			if variant == "" {
				continue
			}
			if _, duplicate := seen[variant]; duplicate {
				continue
			}
			seen[variant] = struct{}{}
			out = append(out, variant)
			if len(out) >= MaxVariants {
				return out
			}
		}
	}
	return out
}

func joinTargetPath(base *url.URL, variant string) (string, error) {
	if !strings.HasPrefix(variant, "/") || strings.ContainsAny(variant, "\x00\r\n") {
		return "", errors.New("variante de chemin invalide")
	}
	raw, query, _ := strings.Cut(variant, "?")
	decoded, err := url.PathUnescape(raw)
	if err != nil {
		return "", err
	}
	copy := *base
	copy.Path = decoded
	copy.RawPath = raw
	copy.RawQuery = query
	return copy.String(), nil
}

func (s *Scanner) baseline(ctx context.Context, target string) (*url.URL, fuzz.Response, error) {
	var lastErr error
	var secours *url.URL
	var secoursReponse fuzz.Response
	for _, scheme := range []string{"https", "http"} {
		base := &url.URL{Scheme: scheme, Host: target}
		baselineURL, err := joinTargetPath(base, fmt.Sprintf("/.hydra-absent-%d", time.Now().UnixNano()))
		if err != nil {
			return nil, fuzz.Response{}, err
		}
		response, err := s.get(ctx, baselineURL)
		if err != nil {
			lastErr = err
			continue
		}
		if response.Status == 403 || response.Status == 404 {
			return base, response, nil
		}
		if secours == nil {
			secours, secoursReponse = base, response
		}
		lastErr = fmt.Errorf("référence HTTP %d non concluante", response.Status)
	}
	if secours != nil {
		return secours, secoursReponse, nil
	}
	return nil, fuzz.Response{}, lastErr
}

func (s *Scanner) get(ctx context.Context, requestURL string) (fuzz.Response, error) {
	return s.getLimite(ctx, requestURL, 2*1024*1024)
}

func (s *Scanner) getLimite(ctx context.Context, requestURL string, limite int64) (fuzz.Response, error) {
	return s.envoyerLimite(ctx, http.MethodGet, requestURL, nil, nil, limite)
}

func (s *Scanner) envoyerLimite(ctx context.Context, methode, requestURL string, corps []byte, entetes map[string]string, limite int64) (fuzz.Response, error) {
	parsed, err := url.Parse(requestURL)
	if err != nil {
		return fuzz.Response{}, err
	}
	release, err := s.limiter.Acquire(ctx, parsed.Host)
	if err != nil {
		return fuzz.Response{}, err
	}
	defer release()
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		var lecteur io.Reader
		if corps != nil {
			lecteur = bytes.NewReader(corps)
		}
		req, err := http.NewRequestWithContext(ctx, methode, requestURL, lecteur)
		if err != nil {
			return fuzz.Response{}, err
		}
		req.Header.Set("User-Agent", "Hydra-Defensive-Scanner/1.0")
		req.Header.Set("Accept", "text/plain,application/json,text/html;q=0.8")
		for cle, valeur := range entetes {
			req.Header.Set(cle, valeur)
		}
		if s.store.StringSetting(ctx, "waf_bypass", "false") == "true" {
			req.Header.Set("X-Forwarded-For", "127.0.0.1")
			req.Header.Set("X-Originating-IP", "127.0.0.1")
			req.Header.Set("X-Remote-IP", "127.0.0.1")
			req.Header.Set("X-Client-IP", "127.0.0.1")
			req.Header.Set("X-Real-IP", "127.0.0.1")
			req.Header.Set("X-Forwarded-Proto", "https")
		}
		client := s.client
		if strings.HasPrefix(requestURL, "https://crt.sh/") {
			client = s.clientLong
		}
		empreinte := s.store.StringSetting(ctx, "tls_fingerprint", "false") == "true"
		if empreinte {
			client = s.clientFP
		}
		resp, err := client.Do(req)
		if err != nil && empreinte {
			resp, err = s.client.Do(req.Clone(ctx))
		}
		if err != nil {
			lastErr = err
			break
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, limite))
		resp.Body.Close()
		if readErr != nil {
			return fuzz.Response{}, readErr
		}
		if resp.StatusCode == 429 || resp.StatusCode == 503 {
			lastErr = fmt.Errorf("limitation HTTP %d", resp.StatusCode)
			delay := time.Duration(1<<attempt) * time.Second
			if retry := resp.Header.Get("Retry-After"); retry != "" {
				if seconds, err := strconv.Atoi(retry); err == nil && seconds >= 0 && seconds <= 30 {
					delay = time.Duration(seconds) * time.Second
				}
			}
			select {
			case <-ctx.Done():
				return fuzz.Response{}, ctx.Err()
			case <-time.After(delay):
				continue
			}
		}
		if resp.Header.Get("CF-RAY") != "" || resp.Header.Get("X-Sucuri-ID") != "" {
			select {
			case <-ctx.Done():
				return fuzz.Response{}, ctx.Err()
			case <-time.After(150 * time.Millisecond):
			}
		}
		return fuzz.Response{Status: resp.StatusCode, Body: body}, nil
	}
	return fuzz.Response{}, lastErr
}

func (s *Scanner) recordExposure(ctx context.Context, crack store.Crack, host, requestPath string, response fuzz.Response, exposure extract.Exposure) (int, error) {
	findings := exposure.Findings
	if len(findings) == 0 {
		sum := sha256.Sum256(response.Body)
		findings = []extract.Finding{{Service: "generic", Variable: "exposure", Redacted: exposure.Summary, ValueHash: base64.RawURLEncoding.EncodeToString(sum[:])}}
	}
	liveChecks := make(map[string]addons.Result)
	if s.store.StringSetting(ctx, "addons_live", "true") == "true" {
		if key, secret, ok := awsPair(findings); ok {
			if result, err := awscheck.Validate(ctx, key, secret); err == nil {
				liveChecks["aws"] = result
			}
		}
		if user, secret, ok := o365Pair(findings); ok {
			if result, err := o365check.Validate(ctx, user, secret); err == nil {
				liveChecks["o365"] = result
			}
		}
		if hote, user, secret, ok := ftpPair(findings, host); ok {
			result := addons.Result{Scope: user, Action: "Révoquer le compte FTP, contrôler les fichiers déposés", CheckedAt: time.Now().UTC()}
			if err := ftp.Verifier(hote, user, secret); err != nil {
				result.Status = addons.StatusRejected
				result.Reason = "FTP refuse: " + err.Error()
			} else {
				result.Status = addons.StatusValid
				result.Reason = "authentification FTP acceptée sur " + hote
			}
			liveChecks["ftp"] = result
		}
		if hote, user, secret, ok := cpanelPair(findings, host); ok {
			result := addons.Result{Scope: user, Action: "Révoquer le mot de passe cPanel, contrôler les fichiers déposés", CheckedAt: time.Now().UTC()}
			if err := cpanel.Verifier(ctx, hote, user, secret); err != nil {
				result.Status = addons.StatusRejected
				result.Reason = "cPanel refuse: " + err.Error()
			} else {
				result.Status = addons.StatusValid
				result.Reason = "authentification cPanel acceptée sur " + hote
			}
			liveChecks["cpanel"] = result
		}
		if tenant, id, secret, ok := azurePair(findings); ok {
			if result, err := azurecheck.Validate(ctx, tenant, id, secret); err == nil {
				liveChecks["azure"] = result
			}
		}
		for _, finding := range findings {
			if strings.EqualFold(finding.Service, "mailchimp") {
				if result, err := mailchimpcheck.Validate(ctx, finding.Value); err == nil {
					liveChecks["mailchimp"] = result
				}
				break
			}
		}
		for _, finding := range findings {
			if strings.EqualFold(finding.Service, "stripe") {
				if result, err := stripecheck.Validate(ctx, finding.Value); err == nil {
					liveChecks["stripe"] = result
				}
				break
			}
		}
		if key, secret, ok := mailjetPair(findings); ok {
			if result, err := mailjetcheck.Validate(ctx, key, secret); err == nil {
				liveChecks["mailjet"] = result
			}
		}
		for _, finding := range findings {
			if strings.EqualFold(finding.Service, "mailgun") {
				if result, err := mailguncheck.Validate(ctx, finding.Value); err == nil {
					liveChecks["mailgun"] = result
				}
				break
			}
		}
		for _, finding := range findings {
			if strings.EqualFold(finding.Service, "brevo") {
				if result, err := brevocheck.Validate(ctx, finding.Value); err == nil {
					liveChecks["brevo"] = result
				}
				break
			}
		}
		for _, finding := range findings {
			if strings.EqualFold(finding.Service, "postmark") {
				if result, err := postmarkcheck.Validate(ctx, finding.Value); err == nil {
					liveChecks["postmark"] = result
				}
				break
			}
		}
		for _, finding := range findings {
			if strings.EqualFold(finding.Service, "sparkpost") {
				if result, err := sparkpostcheck.Validate(ctx, finding.Value); err == nil {
					liveChecks["sparkpost"] = result
				}
				break
			}
		}
		for _, finding := range findings {
			if strings.EqualFold(finding.Service, "mandrill") {
				if result, err := mandrillcheck.Validate(ctx, finding.Value); err == nil {
					liveChecks["mandrill"] = result
				}
				break
			}
		}
		for _, finding := range findings {
			switch {
			case strings.EqualFold(finding.Service, "openai"):
				if result, err := aicheck.ValidateOpenAI(ctx, finding.Value); err == nil {
					liveChecks["openai"] = result
				}
			case strings.EqualFold(finding.Service, "anthropic"):
				if result, err := aicheck.ValidateAnthropic(ctx, finding.Value); err == nil {
					liveChecks["anthropic"] = result
				}
			case strings.EqualFold(finding.Service, "gemini"):
				if result, err := aicheck.ValidateGemini(ctx, finding.Value); err == nil {
					liveChecks["gemini"] = result
				}
			case strings.EqualFold(finding.Service, "xai"):
				if result, err := aicheck.ValidateXAI(ctx, finding.Value); err == nil {
					liveChecks["xai"] = result
				}
			case strings.EqualFold(finding.Service, "mistral"):
				if result, err := aicheck.ValidateMistral(ctx, finding.Value); err == nil {
					liveChecks["mistral"] = result
				}
			case strings.EqualFold(finding.Service, "groq"):
				if result, err := aicheck.ValidateGroq(ctx, finding.Value); err == nil {
					liveChecks["groq"] = result
				}
			case strings.EqualFold(finding.Service, "openrouter"):
				if result, err := aicheck.ValidateOpenRouter(ctx, finding.Value); err == nil {
					liveChecks["openrouter"] = result
				}
			case strings.EqualFold(finding.Service, "huggingface"):
				if result, err := aicheck.ValidateHuggingFace(ctx, finding.Value); err == nil {
					liveChecks["huggingface"] = result
				}
			case strings.EqualFold(finding.Service, "replicate"):
				if result, err := aicheck.ValidateReplicate(ctx, finding.Value); err == nil {
					liveChecks["replicate"] = result
				}
			case strings.EqualFold(finding.Service, "cohere"):
				if result, err := aicheck.ValidateCohere(ctx, finding.Value); err == nil {
					liveChecks["cohere"] = result
				}
			case strings.EqualFold(finding.Service, "togetherai"):
				if result, err := aicheck.ValidateTogether(ctx, finding.Value); err == nil {
					liveChecks["togetherai"] = result
				}
			case strings.EqualFold(finding.Service, "fireworks"):
				if result, err := aicheck.ValidateFireworks(ctx, finding.Value); err == nil {
					liveChecks["fireworks"] = result
				}
			case strings.EqualFold(finding.Service, "elevenlabs"):
				if result, err := aicheck.ValidateElevenLabs(ctx, finding.Value); err == nil {
					liveChecks["elevenlabs"] = result
				}
			}
		}
	}
	created := 0
	seenServices := make(map[string]struct{})
	for _, finding := range findings {
		service := finding.Service
		if service == "" {
			service = "generic"
		}
		if _, duplicate := seenServices[service+"\x00"+finding.ValueHash]; duplicate {
			continue
		}
		seenServices[service+"\x00"+finding.ValueHash] = struct{}{}
		rating := score.Score(exposure.Vuln, service, len(findings))
		result := s.addons.Validate(ctx, addons.Evidence{Service: service, Redacted: finding.Redacted, Hash: finding.ValueHash, Value: finding.Value})
		if replacement, ok := liveChecks[service]; ok {
			result = replacement
		}
		smtpUsable := result.Status == addons.StatusPlausible && (service == "smtp" || service == "o365")
		secretEnc, _ := s.store.Encrypt(finding.Value)
		statut := string(result.Status)
		if result.Status == addons.StatusDetected {
			statut = "raw"
		}
		hit, err := s.store.UpsertHit(ctx, store.Hit{CrackID: crack.ID, UserID: crack.UserID, Host: host, Path: requestPath,
			Vuln: exposure.Vuln, Service: service, SecretRedacted: finding.Redacted, SecretHash: s.store.Fingerprint(finding.ValueHash), SecretEnc: secretEnc,
			Status: statut, Points: rating.Points, CashScore: rating.Priority, SMTPUsable: smtpUsable})
		if err != nil {
			return created, err
		}
		encoded, _ := json.Marshal(result)
		if charge, err := json.Marshal(hit); err == nil {
			_ = s.store.EmpilerLivraison(ctx, crack.UserID, "hit.created", charge)
		}
		if err := s.store.RecordHitCheck(ctx, hit.ID, service, string(encoded)); err != nil {
			return created, err
		}
		created++
		if s.OnHit != nil {
			s.OnHit(hit)
		}
	}
	return created, nil
}

// pagePartagee recupere la page d accueil une seule fois pour les phases js et exploration.
type pagePartagee struct {
	once sync.Once
	page fuzz.Response
	err  error
}

func (p *pagePartagee) obtenir(ctx context.Context, s *Scanner, base *url.URL) (fuzz.Response, error) {
	p.once.Do(func() {
		p.page, p.err = s.get(ctx, base.String()+"/")
	})
	return p.page, p.err
}

func (s *Scanner) jsIntel(ctx context.Context, crack store.Crack, base *url.URL, target string, stats *Stats, partagee *pagePartagee) {
	page, err := partagee.obtenir(ctx, s, base)
	if err != nil || page.Status >= 400 {
		return
	}
	if r2s.NextJS(page.Body) {
		s.probeR2S(ctx, crack, base, target, stats)
	}
	endpoints := make([]string, 0, 32)
	if s.store.StringSetting(ctx, "ajs", "false") == "true" && ajs.Present(page.Body) {
		s.probeAJS(ctx, crack, target, page.Body, stats)
	}
	type chargement struct {
		chemin   string
		response fuzz.Response
		ok       bool
	}
	scripts := jsintel.ScriptsWith(page.Body, base, s.store.StringSetting(ctx, "js_ext", "false") == "true")
	charges := make([]chargement, len(scripts))
	var attente sync.WaitGroup
	sem := make(chan struct{}, 4)
	for i, script := range scripts {
		if ctx.Err() != nil {
			return
		}
		attente.Add(1)
		sem <- struct{}{}
		go func(i int, script string) {
			defer attente.Done()
			defer func() { <-sem }()
			ctxt, annule := context.WithTimeout(ctx, 4*time.Second)
			defer annule()
			response, err := s.get(ctxt, script)
			stats.IncRequests()
			if err != nil || response.Status != 200 {
				return
			}
			charges[i] = chargement{chemin: script, response: response, ok: true}
		}(i, script)
	}
	attente.Wait()
	for _, charge := range charges {
		if !charge.ok {
			continue
		}
		path := "/"
		if parsed, err := url.Parse(charge.chemin); err == nil && parsed.Path != "" {
			path = parsed.Path
		}
		if exposure, ok := extract.Detect(path, charge.response.Body); ok && exposure.Confidence >= 55 {
			if filtered, keep := FilterFindings(exposure, chunkPath(path)); keep {
				if created, err := s.recordExposure(ctx, crack, target, path, charge.response, filtered); err == nil {
					stats.IncHits(created)
				}
			}
		}
		discovered := jsintel.Endpoints(charge.response.Body)
		endpoints = append(endpoints, discovered...)
		stats.IncEndpoints(len(discovered))
		for _, lib := range jsintel.Libraries(charge.response.Body) {
			if !lib.Vulnerable {
				continue
			}
			if created, err := s.recordLibrary(ctx, crack, target, path, lib); err == nil {
				stats.IncHits(created)
			}
		}
		mappings := jsintel.Maps(charge.response.Body, base)
		cartes := make([]chargement, len(mappings))
		var cartesAttente sync.WaitGroup
		cartesSem := make(chan struct{}, 4)
		for j, mapping := range mappings {
			cartesAttente.Add(1)
			cartesSem <- struct{}{}
			go func(j int, mapping string) {
				defer cartesAttente.Done()
				defer func() { <-cartesSem }()
				ctxt, annule := context.WithTimeout(ctx, 4*time.Second)
				defer annule()
				mapped, err := s.get(ctxt, mapping)
				stats.IncRequests()
				if err != nil || mapped.Status != 200 {
					return
				}
				cartes[j] = chargement{chemin: mapping, response: mapped, ok: true}
			}(j, mapping)
		}
		cartesAttente.Wait()
		for _, carte := range cartes {
			if !carte.ok {
				continue
			}
			if exposure, ok := extract.Detect(carte.chemin, carte.response.Body); ok && exposure.Confidence >= 55 {
				if created, err := s.recordExposure(ctx, crack, target, carte.chemin, carte.response, exposure); err == nil {
					stats.IncHits(created)
				}
			}
		}
	}
	if len(endpoints) > 0 && s.store.StringSetting(ctx, "uafr", "false") == "true" {
		s.probeUAFR(ctx, crack, base, target, endpoints, stats)
	}
}

// probeVariantes teste les formes du chemin et enregistre les expositions.
func (s *Scanner) probeVariantes(ctx context.Context, crack store.Crack, target string, pathConfig store.Path, base *url.URL, baseline fuzz.Response, stats *Stats) {
	variants := fuzz.VariantPaths(pathConfig.Raw)
	if s.store.StringSetting(ctx, "variants_extended", "false") == "true" {
		variants = fuzz.VariantsExtended(pathConfig.Raw)
	}
	variants = mergeVariants(variants, pathConfig.Variants)
	finVar := stats.Phase("variantes")
	type resultat struct {
		variant  string
		url      string
		response fuzz.Response
		ok       bool
	}
	resultats := make([]resultat, len(variants))
	var attente sync.WaitGroup
	for i, variant := range variants {
		requestURL, err := joinTargetPath(base, variant)
		if err != nil {
			stats.IncErrors()
			continue
		}
		attente.Add(1)
		go func(i int, variant, requestURL string) {
			defer attente.Done()
			response, err := s.get(ctx, requestURL)
			stats.IncRequests()
			if err != nil {
				stats.IncErrors()
				return
			}
			resultats[i] = resultat{variant: variant, url: requestURL, response: response, ok: true}
		}(i, variant, requestURL)
	}
	attente.Wait()
	finVar()
	responses := make([]fuzz.Response, 0, len(variants))
	for _, resultat := range resultats {
		if !resultat.ok {
			continue
		}
		variant, requestURL, response := resultat.variant, resultat.url, resultat.response
		responses = append(responses, response)

		decision := fuzz.Compare(baseline, response)
		if !decision.Divergent {
			continue
		}
		stats.IncDivergent()
		if baseURL, err := url.Parse(requestURL); err == nil {
			if len(upload.Chercher(response.Body, baseURL)) > 0 {
				s.enregistrerVecteur(ctx, crack, target, "formulaire", variant, "formulaire d'envoi de fichier")
			}
		}
		exposure, ok := extract.Detect(pathConfig.Raw, response.Body)
		if !ok || exposure.Confidence < 55 {
			continue
		}
		if fuzz.RegularResponses(responses) && len(responses) >= 3 {
			continue
		}
		created, err := s.recordExposure(ctx, crack, target, variant, response, exposure)
		if err != nil {
			stats.IncErrors()
			continue
		}
		stats.IncHits(created)
	}
}

// probeNVCA cherche les fichiers de configuration de framework exposés en clair.
func (s *Scanner) probeNVCA(ctx context.Context, crack store.Crack, base *url.URL, target string, stats *Stats) {
	type resultatNVCA struct {
		chemin   string
		response fuzz.Response
		ok       bool
	}
	resultats := make([]resultatNVCA, len(nvca.Candidats))
	var attente sync.WaitGroup
	for i, chemin := range nvca.Candidats {
		requestURL, err := joinTargetPath(base, chemin)
		if err != nil {
			continue
		}
		attente.Add(1)
		go func(i int, chemin, requestURL string) {
			defer attente.Done()
			response, err := s.get(ctx, requestURL)
			stats.IncRequests()
			if err != nil || response.Status != 200 {
				return
			}
			resultats[i] = resultatNVCA{chemin: chemin, response: response, ok: true}
		}(i, chemin, requestURL)
	}
	attente.Wait()
	for _, resultat := range resultats {
		if !resultat.ok {
			continue
		}
		indice, ok := nvca.Parse(resultat.chemin, resultat.response.Body)
		if !ok {
			continue
		}
		if created, err := s.recordNVCA(ctx, crack, target, resultat.chemin, resultat.response, indice); err == nil {
			stats.IncHits(created)
		}
	}
}

// recordNVCA conserve la configuration exposée puis ses secrets éventuels.
func (s *Scanner) recordNVCA(ctx context.Context, crack store.Crack, host, chemin string, response fuzz.Response, indice nvca.Indice) (int, error) {
	preuve := "configuration " + indice.Framework + " exposée"
	if len(indice.Variables) > 0 {
		preuve += " · variables: " + strings.Join(indice.Variables, ",")
	}
	if len(indice.Identifiants) > 0 {
		preuve += " · identifiants: " + strings.Join(indice.Identifiants, ",")
	}
	rating := score.Score("nvca-config-access", indice.Framework, 1)
	hit, err := s.store.UpsertHit(ctx, store.Hit{CrackID: crack.ID, UserID: crack.UserID, Host: host, Path: chemin,
		Vuln: "nvca-config-access", Service: indice.Framework, SecretRedacted: preuve,
		SecretHash: s.store.Fingerprint("nvca\x00" + host + "\x00" + chemin), Status: "detected",
		Points: rating.Points, CashScore: rating.Priority})
	if err != nil {
		return 0, err
	}
	created := 1
	if s.OnHit != nil {
		s.OnHit(hit)
	}
	if exposure, ok := extract.Detect(chemin, response.Body); ok && exposure.Confidence >= 55 {
		exposure.Vuln = "nvca-secret"
		if extra, err := s.recordExposure(ctx, crack, host, chemin, response, exposure); err == nil {
			created += extra
		}
	}
	return created, nil
}

// probeAJS signale une application AngularJS et analyse ses blocs en ligne.
func (s *Scanner) probeAJS(ctx context.Context, crack store.Crack, target string, page []byte, stats *Stats) {
	rating := score.Score("ajs-angularjs", "angularjs", 1)
	proof := "application AngularJS"
	if version := ajs.Version(page); version != "" {
		proof += " " + version
	}
	hit, err := s.store.UpsertHit(ctx, store.Hit{CrackID: crack.ID, UserID: crack.UserID, Host: target, Path: "/",
		Vuln: "ajs-angularjs", Service: "angularjs", SecretRedacted: proof,
		SecretHash: s.store.Fingerprint("ajs\x00" + target), Status: "detected",
		Points: rating.Points, CashScore: rating.Priority})
	if err == nil {
		stats.IncHits(1)
		if s.OnHit != nil {
			s.OnHit(hit)
		}
	}
	for index, body := range ajs.Inline(page) {
		if ctx.Err() != nil {
			return
		}
		exposure, ok := extract.Detect("/", body)
		if !ok || exposure.Confidence < 55 {
			continue
		}
		requestPath := fmt.Sprintf("/#inline-%d", index+1)
		if created, err := s.recordExposure(ctx, crack, target, requestPath, fuzz.Response{Status: 200, Body: body}, exposure); err == nil {
			stats.IncHits(created)
		}
	}
}

// probeUAFR tente une lecture de fichier non authentifiée sur les points
// d'entrée qui ressemblent à des lecteurs.
func (s *Scanner) probeUAFR(ctx context.Context, crack store.Crack, base *url.URL, target string, endpoints []string, stats *Stats) {
	for _, endpoint := range uafr.Candidates(endpoints) {
		for _, probe := range uafr.Probes {
			if ctx.Err() != nil {
				return
			}
			requestURL, err := uafr.Build(base, endpoint, probe.Param, probe.Payload)
			if err != nil {
				continue
			}
			response, err := s.get(ctx, requestURL)
			stats.IncRequests()
			if err != nil {
				stats.IncErrors()
				continue
			}
			if response.Status != 200 || !uafr.Confirm(response.Body) {
				continue
			}
			if created, err := s.recordUAFR(ctx, crack, target, endpoint, probe.Param, probe.Payload); err == nil {
				stats.IncHits(created)
			}
			break
		}
	}
}

func (s *Scanner) recordUAFR(ctx context.Context, crack store.Crack, host, endpoint, param, payload string) (int, error) {
	rating := score.Score("uafr-file-read", "uafr", 1)
	proof := endpoint + " " + param + "=" + payload
	hit, err := s.store.UpsertHit(ctx, store.Hit{CrackID: crack.ID, UserID: crack.UserID, Host: host, Path: endpoint,
		Vuln: "uafr-file-read", Service: "uafr", SecretRedacted: proof,
		SecretHash: s.store.Fingerprint("uafr\x00" + host + "\x00" + endpoint), Status: "detected",
		Points: rating.Points, CashScore: rating.Priority})
	if err != nil {
		return 0, err
	}
	if s.OnHit != nil {
		s.OnHit(hit)
	}
	return 1, nil
}

var (
	bitbucketAPI = "https://api.bitbucket.org/2.0"
	githubAPI    = "https://api.github.com"
	bitbucketRaw = "https://bitbucket.org"
	githubRaw    = "https://raw.githubusercontent.com"
	gitlabAPI    = "https://gitlab.com/api/v4"
)

// rawURL compose l'URL brute d'un fichier de dépôt.
func rawURL(repo ggb.Repo, branche, chemin string) (string, error) {
	chemin = strings.TrimPrefix(chemin, "/")
	switch repo.Provider {
	case "github":
		return githubRaw + "/" + repo.Owner + "/" + repo.Name + "/" + url.PathEscape(branche) + "/" + chemin, nil
	case "gitlab":
		return gitlabAPI + "/projects/" + ggb.Echappe(repo.Owner+"/"+repo.Name) + "/repository/files/" + ggb.Echappe(chemin) + "/raw?ref=" + url.QueryEscape(branche), nil
	case "bitbucket":
		return bitbucketRaw + "/" + repo.Owner + "/" + repo.Name + "/raw/" + url.PathEscape(branche) + "/" + chemin, nil
	}
	return "", fmt.Errorf("fournisseur de dépôt non pris en charge: %s", repo.Provider)
}

// filtreDepot réduit le bruit des fichiers de configuration volumineux:
// un .env garde tout, les autres sont plafonnés en motifs génériques.
func filtreDepot(chemin string, exposure extract.Exposure) (extract.Exposure, bool) {
	lower := strings.ToLower(chemin)
	if strings.HasPrefix(lower, ".env") || strings.Contains(lower, "/.env") {
		return exposure, true
	}
	kept := make([]extract.Finding, 0, len(exposure.Findings))
	generiques := 0
	for _, finding := range exposure.Findings {
		if finding.Service == "" || finding.Service == "generic" {
			if generiques >= 3 {
				continue
			}
			generiques++
		}
		kept = append(kept, finding)
	}
	if len(kept) == 0 {
		return exposure, false
	}
	exposure.Findings = kept
	return exposure, true
}

// ggbVuln marque une exposition repérée dans un dépôt, pour la distinguer
// d'une exposition servie directement par le site.
func ggbVuln(vuln string) string {
	if vuln == "" {
		return "ggb-exposure"
	}
	return "ggb-" + vuln
}

// listRepo renvoie la branche par défaut et les fichiers de configuration.
func (s *Scanner) listRepo(ctx context.Context, repo ggb.Repo, stats *Stats) (string, []string, error) {
	switch repo.Provider {
	case "github":
		response, err := s.get(ctx, githubAPI+"/repos/"+repo.Owner+"/"+repo.Name)
		stats.IncRequests()
		if err != nil || response.Status != 200 {
			return "", nil, fmt.Errorf("dépôt inaccessible")
		}
		var meta struct {
			Branche string `json:"default_branch"`
		}
		if err := json.Unmarshal(response.Body, &meta); err != nil || meta.Branche == "" {
			return "", nil, fmt.Errorf("branche par défaut illisible")
		}
		arbre, err := s.get(ctx, fmt.Sprintf("%s/repos/%s/%s/git/trees/%s?recursive=1", githubAPI, repo.Owner, repo.Name, url.PathEscape(meta.Branche)))
		stats.IncRequests()
		if err != nil || arbre.Status != 200 {
			return "", nil, fmt.Errorf("arborescence inaccessible")
		}
		var contenu struct {
			Tree []struct {
				Chemin string `json:"path"`
				Type   string `json:"type"`
			} `json:"tree"`
		}
		if err := json.Unmarshal(arbre.Body, &contenu); err != nil {
			return "", nil, err
		}
		chemins := make([]string, 0, len(contenu.Tree))
		for _, entree := range contenu.Tree {
			if entree.Type == "blob" {
				chemins = append(chemins, entree.Chemin)
			}
		}
		return meta.Branche, ggb.Filtrer(chemins), nil
	case "gitlab":
		projet := ggb.Echappe(repo.Owner + "/" + repo.Name)
		response, err := s.get(ctx, gitlabAPI+"/projects/"+projet)
		stats.IncRequests()
		if err != nil || response.Status != 200 {
			return "", nil, fmt.Errorf("dépôt inaccessible")
		}
		var meta struct {
			Branche string `json:"default_branch"`
		}
		if err := json.Unmarshal(response.Body, &meta); err != nil || meta.Branche == "" {
			return "", nil, fmt.Errorf("branche par défaut illisible")
		}
		arbre, err := s.get(ctx, gitlabAPI+"/projects/"+projet+"/repository/tree?recursive=true&per_page=100&ref="+url.QueryEscape(meta.Branche))
		stats.IncRequests()
		if err != nil || arbre.Status != 200 {
			return "", nil, fmt.Errorf("arborescence inaccessible")
		}
		var entrees []struct {
			Chemin string `json:"path"`
			Type   string `json:"type"`
		}
		if err := json.Unmarshal(arbre.Body, &entrees); err != nil {
			return "", nil, err
		}
		chemins := make([]string, 0, len(entrees))
		for _, entree := range entrees {
			if entree.Type == "blob" {
				chemins = append(chemins, entree.Chemin)
			}
		}
		return meta.Branche, ggb.Filtrer(chemins), nil
	case "bitbucket":
		response, err := s.get(ctx, bitbucketAPI+"/repositories/"+repo.Owner+"/"+repo.Name)
		stats.IncRequests()
		if err != nil || response.Status != 200 {
			return "", nil, fmt.Errorf("dépôt inaccessible")
		}
		var meta struct {
			Branche struct {
				Nom string `json:"name"`
			} `json:"mainbranch"`
		}
		if err := json.Unmarshal(response.Body, &meta); err != nil || meta.Branche.Nom == "" {
			return "", nil, fmt.Errorf("branche par défaut illisible")
		}
		adresse := bitbucketAPI + "/repositories/" + repo.Owner + "/" + repo.Name + "/src/" + url.PathEscape(meta.Branche.Nom) + "/?pagelen=100"
		chemins := make([]string, 0, 64)
		for page := 0; page < 3 && adresse != ""; page++ {
			liste, err := s.get(ctx, adresse)
			stats.IncRequests()
			if err != nil || liste.Status != 200 {
				break
			}
			var contenu struct {
				Suivant string `json:"next"`
				Values  []struct {
					Chemin string `json:"path"`
					Type   string `json:"type"`
				} `json:"values"`
			}
			if err := json.Unmarshal(liste.Body, &contenu); err != nil {
				break
			}
			for _, entree := range contenu.Values {
				if entree.Type == "commit_file" {
					chemins = append(chemins, entree.Chemin)
				}
			}
			adresse = contenu.Suivant
		}
		if len(chemins) == 0 {
			return "", nil, fmt.Errorf("arborescence inaccessible")
		}
		return meta.Branche.Nom, ggb.Filtrer(chemins), nil
	}
	return "", nil, fmt.Errorf("fournisseur de dépôt non pris en charge: %s", repo.Provider)
}

// scanRepo analyse les fichiers de configuration d'un dépôt public.
func (s *Scanner) scanRepo(ctx context.Context, crack store.Crack, target string, repo ggb.Repo, stats *Stats) {
	branche, fichiers, err := s.listRepo(ctx, repo, stats)
	if err != nil || len(fichiers) == 0 {
		return
	}
	stats.IncRepos()
	stats.IncEndpoints(len(fichiers))
	for _, fichier := range fichiers {
		if ctx.Err() != nil {
			return
		}
		lien, err := rawURL(repo, branche, fichier)
		if err != nil {
			continue
		}
		response, err := s.get(ctx, lien)
		stats.IncRequests()
		if err != nil || response.Status != 200 {
			continue
		}
		stats.IncFiles()
		exposure, ok := extract.Detect(fichier, response.Body)
		if !ok || exposure.Confidence < 55 {
			continue
		}
		exposure, keep := filtreDepot(fichier, exposure)
		if !keep {
			continue
		}
		exposure.Vuln = ggbVuln(exposure.Vuln)
		if created, err := s.recordExposure(ctx, crack, target, fichier, response, exposure); err == nil {
			stats.IncHits(created)
		}
	}
}

func (s *Scanner) recordLibrary(ctx context.Context, crack store.Crack, host, requestPath string, lib jsintel.Library) (int, error) {
	rating := score.Score("lib-vulnerable", lib.Name, 1)
	hit, err := s.store.UpsertHit(ctx, store.Hit{CrackID: crack.ID, UserID: crack.UserID, Host: host, Path: requestPath,
		Vuln: "lib-vulnerable", Service: lib.Name, SecretRedacted: lib.Name + " " + lib.Version,
		SecretHash: s.store.Fingerprint(lib.Name + "\x00" + lib.Version + "\x00" + host),
		Status:     "detected", Points: rating.Points, CashScore: rating.Priority})
	if err != nil {
		return 0, err
	}
	if s.OnHit != nil {
		s.OnHit(hit)
	}
	return 1, nil
}

func (s *Scanner) probeR2S(ctx context.Context, crack store.Crack, base *url.URL, target string, stats *Stats) {
	release, err := s.limiter.Acquire(ctx, base.Host)
	if err != nil {
		return
	}
	defer release()
	probeURL := *base
	probeURL.Path = "/"
	result, err := r2s.Probe(ctx, s.client, &probeURL)
	stats.IncRequests()
	if err != nil || !result.Vulnerable {
		return
	}
	if created, err := s.recordR2S(ctx, crack, target, result); err == nil {
		stats.IncHits(created)
	}
}

func (s *Scanner) recordR2S(ctx context.Context, crack store.Crack, host string, result r2s.Result) (int, error) {
	rating := score.Score("r2s-cve-2025-55182", "nextjs", 1)
	proof := fmt.Sprintf("HTTP %d text/x-component digest:%s", result.Status, result.Digest)
	hit, err := s.store.UpsertHit(ctx, store.Hit{CrackID: crack.ID, UserID: crack.UserID, Host: host, Path: "/",
		Vuln: "r2s-cve-2025-55182", Service: "nextjs", SecretRedacted: proof,
		SecretHash: s.store.Fingerprint("r2s\x00" + host), Status: "detected",
		Points: rating.Points, CashScore: rating.Priority})
	if err != nil {
		return 0, err
	}
	if s.OnHit != nil {
		s.OnHit(hit)
	}
	return 1, nil
}

// FilterFindings retire les motifs génériques sur les fichiers de
// framework, où le code minifié produit beaucoup de faux positifs.
// Les findings typés (smtp, database, api…) sont toujours conservés.
func FilterFindings(exposure extract.Exposure, chunk bool) (extract.Exposure, bool) {
	if !chunk {
		return exposure, true
	}
	kept := make([]extract.Finding, 0, len(exposure.Findings))
	generiques := 0
	for _, finding := range exposure.Findings {
		if finding.Service == "" || finding.Service == "generic" {
			if generiques >= 2 {
				continue
			}
			generiques++
		}
		kept = append(kept, finding)
	}
	if len(kept) == 0 {
		return exposure, false
	}
	exposure.Findings = kept
	return exposure, true
}

func chunkPath(path string) bool {
	if strings.HasSuffix(path, ".min.js") {
		return true
	}
	if strings.HasSuffix(path, ".js") && strings.Contains(path, "/assets/") {
		return true
	}
	return strings.Contains(path, "/_next/static/") || strings.Contains(path, "/static/js/")
}

// awsPair recompose la paire AWS dispersée en deux variables distinctes.
func awsPair(findings []extract.Finding) (string, string, bool) {
	var key, secret string
	for _, finding := range findings {
		switch strings.ToUpper(finding.Variable) {
		case "AWS_ACCESS_KEY_ID", "AWS_ACCESS_KEY":
			key = finding.Value
		case "AWS_SECRET_ACCESS_KEY", "AWS_SECRET_KEY":
			secret = finding.Value
		}
	}
	if key == "" || secret == "" {
		return "", "", false
	}
	return key, secret, true
}

// o365Pair recompose la paire Microsoft 365 dispersée en variables distinctes.
func o365Pair(findings []extract.Finding) (string, string, bool) {
	var user, secret string
	for _, finding := range findings {
		if !strings.EqualFold(finding.Service, "o365") {
			continue
		}
		upper := strings.ToUpper(finding.Variable)
		if strings.Contains(upper, "USER") || strings.Contains(upper, "EMAIL") || strings.Contains(upper, "LOGIN") {
			user = finding.Value
		}
		if strings.Contains(upper, "PASS") || strings.Contains(upper, "SECRET") {
			secret = finding.Value
		}
	}
	if user == "" || secret == "" {
		return "", "", false
	}
	return user, secret, true
}

// ftpPair recompose l'hote, l'utilisateur et le secret FTP disperses.
func ftpPair(findings []extract.Finding, hoteDefaut string) (string, string, string, bool) {
	hote := hoteDefaut
	var user, secret string
	for _, finding := range findings {
		if !strings.EqualFold(finding.Service, "ftp") {
			continue
		}
		upper := strings.ToUpper(finding.Variable)
		switch {
		case strings.Contains(upper, "HOST"), strings.Contains(upper, "SERVER"):
			hote = finding.Value
		case strings.Contains(upper, "USER"), strings.Contains(upper, "LOGIN"):
			user = finding.Value
		case strings.Contains(upper, "PASS"), strings.Contains(upper, "SECRET"):
			secret = finding.Value
		}
	}
	if hote == "" || user == "" || secret == "" {
		return "", "", "", false
	}
	return hote, user, secret, true
}

// cpanelPair recompose l'hote, l'utilisateur et le secret cPanel disperses.
func cpanelPair(findings []extract.Finding, hoteDefaut string) (string, string, string, bool) {
	hote := hoteDefaut
	var user, secret string
	for _, finding := range findings {
		if !strings.EqualFold(finding.Service, "cpanel") {
			continue
		}
		upper := strings.ToUpper(finding.Variable)
		switch {
		case strings.Contains(upper, "HOST"), strings.Contains(upper, "SERVER"):
			hote = finding.Value
		case strings.Contains(upper, "USER"), strings.Contains(upper, "LOGIN"):
			user = finding.Value
		case strings.Contains(upper, "PASS"), strings.Contains(upper, "SECRET"):
			secret = finding.Value
		}
	}
	if hote == "" || user == "" || secret == "" {
		return "", "", "", false
	}
	return hote, user, secret, true
}

// azurePair recompose le triplet Azure dispersé en variables distinctes.
func azurePair(findings []extract.Finding) (string, string, string, bool) {
	var tenant, id, secret string
	for _, finding := range findings {
		switch strings.ToUpper(finding.Variable) {
		case "AZURE_TENANT_ID", "AZURE_TENANT", "AAD_TENANT_ID":
			tenant = finding.Value
		case "AZURE_CLIENT_ID", "AAD_CLIENT_ID", "AZURE_AD_CLIENT_ID":
			id = finding.Value
		case "AZURE_CLIENT_SECRET", "AAD_CLIENT_SECRET", "AZURE_AD_CLIENT_SECRET":
			secret = finding.Value
		}
	}
	if id == "" || secret == "" {
		return "", "", "", false
	}
	if tenant == "" {
		tenant = "organizations"
	}
	return tenant, id, secret, true
}

// mailjetPair recompose la paire Mailjet dispersée en deux variables distinctes.
func mailjetPair(findings []extract.Finding) (string, string, bool) {
	var key, secret string
	for _, finding := range findings {
		switch strings.ToUpper(finding.Variable) {
		case "MAILJET_API_KEY", "MAILJET_KEY", "MAILJET_PUBLIC_KEY", "MJ_APIKEY_PUBLIC":
			key = finding.Value
		case "MAILJET_API_SECRET", "MAILJET_SECRET", "MAILJET_SECRET_KEY", "MJ_APIKEY_PRIVATE":
			secret = finding.Value
		}
	}
	if key == "" || secret == "" {
		return "", "", false
	}
	return key, secret, true
}

// Phase chronometre une etape et cumule sa duree en millisecondes.
func (s *Stats) Phase(nom string) func() {
	debut := time.Now()
	return func() {
		s.mu.Lock()
		if s.Phases == nil {
			s.Phases = make(map[string]int64)
		}
		s.Phases[nom] += time.Since(debut).Milliseconds()
		s.mu.Unlock()
	}
}

// listeProxies assemble les proxies de la base et du reglage.
func listeProxies(ctx context.Context, st *store.Store) string {
	liste, err := st.ProxiesActifs(ctx)
	if err != nil {
		liste = ""
	}
	if extra := st.StringSetting(ctx, "proxy_list", ""); extra != "" {
		if liste != "" {
			liste += ","
		}
		liste += extra
	}
	return liste
}

// RechargerProxies reconstruit le pool depuis la base et le reglage.
func (s *Scanner) RechargerProxies(ctx context.Context) {
	s.repartiteur.Charger(proxy.Nouveau(listeProxies(ctx, s.store), s.transport))
}
