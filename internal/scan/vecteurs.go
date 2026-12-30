package scan

import (
	"context"
	"fmt"
	"math/rand"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"hydra/internal/fuzz"
	"hydra/internal/nuage"
	"hydra/internal/pma"
	"hydra/internal/score"
	"hydra/internal/store"
	"hydra/internal/upload"
)

// decouvrirVecteurs sonde les moyens de depot sans identifiant.
func (s *Scanner) decouvrirVecteurs(ctx context.Context, crack store.Crack, host string, base *url.URL, stats *Stats, budget *budgetRequetes, partagee *pagePartagee) {
	var attente sync.WaitGroup
	if budget.prendre() {
		attente.Add(1)
		go func() {
			defer attente.Done()
			fin := stats.Phase("sonde_put")
			defer fin()
			if libre, raison := s.putDisponible(ctx, base); libre {
				s.enregistrerVecteur(ctx, crack, host, "put", "/", "PUT accepte sur la racine")
				stats.Noter("put", raison)
			} else {
				stats.Noter("put", raison)
			}
		}()
	}
	if budget.prendre() {
		attente.Add(1)
		go func() {
			defer attente.Done()
			fin := stats.Phase("sonde_dav")
			defer fin()
			if chemin, raison := s.davDisponible(ctx, base); chemin != "" {
				s.enregistrerVecteur(ctx, crack, host, "dav", chemin, "WebDAV ouvert sur "+chemin)
				stats.Noter("dav", raison)
			} else {
				stats.Noter("dav", raison)
			}
		}()
	}
	if budget.prendre() {
		attente.Add(1)
		go func() {
			defer attente.Done()
			fin := stats.Phase("sonde_adminer")
			defer fin()
			stats.Noter("adminer", s.decouvrirAdminer(ctx, crack, host, base))
		}()
	}
	if budget.prendre() {
		attente.Add(1)
		go func() {
			defer attente.Done()
			fin := stats.Phase("sonde_pma")
			defer fin()
			stats.Noter("pma", s.decouvrirPma(ctx, crack, host, base))
		}()
	}
	if budget.prendre() {
		attente.Add(1)
		go func() {
			defer attente.Done()
			fin := stats.Phase("sonde_nuage")
			defer fin()
			stats.Noter("nuage", s.decouvrirNuage(ctx, crack, host, base))
		}()
	}
	if budget.prendre() {
		attente.Add(1)
		go func() {
			defer attente.Done()
			fin := stats.Phase("sonde_gestionnaires")
			defer fin()
			stats.Noter("gestionnaires", s.decouvrirEndpoints(ctx, crack, host, base, budget))
		}()
	}
	if s.store.StringSetting(ctx, "crawl", "true") == "true" && budget.prendre() {
		attente.Add(1)
		go func() {
			defer attente.Done()
			fin := stats.Phase("sonde_exploration")
			defer fin()
			stats.Noter("exploration", s.decouvrirFormulaires(ctx, crack, host, base, budget, partagee))
		}()
	}
	attente.Wait()
	if budget.epuise() {
		stats.Noter("budget", "epuise")
	}
}

// amorces releve les chemins declares dans robots.txt et sitemap.xml.
func amorces(ctx context.Context, s *Scanner, base *url.URL) []string {
	var chemins []string
	for _, source := range []string{"/robots.txt", "/sitemap.xml"} {
		reponse, err := s.envoyerLimite(ctx, http.MethodGet, base.Scheme+"://"+base.Host+source, nil, nil, 256*1024)
		if err != nil || reponse.Status != 200 {
			continue
		}
		for _, trouve := range locMotif.FindAllSubmatch(reponse.Body, 40) {
			analyse, err := base.Parse(strings.TrimSpace(string(trouve[1])))
			if err != nil || analyse.Hostname() != base.Hostname() || analyse.Path == "" || analyse.Path == "/" {
				continue
			}
			chemins = append(chemins, analyse.Path)
		}
		for _, ligne := range strings.Split(string(reponse.Body), "\n") {
			ligne = strings.TrimSpace(ligne)
			if !strings.HasPrefix(strings.ToLower(ligne), "sitemap:") {
				continue
			}
			analyse, err := base.Parse(strings.TrimSpace(ligne[len("sitemap:"):]))
			if err != nil || analyse.Hostname() != base.Hostname() || analyse.Path == "" {
				continue
			}
			chemins = append(chemins, analyse.Path)
		}
	}
	if len(chemins) > 10 {
		chemins = chemins[:10]
	}
	return chemins
}

var locMotif = regexp.MustCompile(`(?is)<loc>\s*([^<\s]+)\s*</loc>`)

// decouvrirAdminer cherche un client SQL web ouvert, sans mot de passe.
func (s *Scanner) decouvrirAdminer(ctx context.Context, crack store.Crack, host string, base *url.URL) string {
	ouvert := make([]bool, len(pma.Chemins))
	var attente sync.WaitGroup
	for i, chemin := range pma.Chemins {
		attente.Add(1)
		go func(i int, chemin string) {
			defer attente.Done()
			adresse := base.Scheme + "://" + base.Host + chemin
			reponse, err := s.envoyerLimite(ctx, http.MethodGet, adresse, nil, nil, 512*1024)
			if err != nil || reponse.Status != 200 {
				return
			}
			ouvert[i] = pma.Ouvert(reponse.Body)
		}(i, chemin)
	}
	attente.Wait()
	for i, ok := range ouvert {
		if !ok {
			continue
		}
		chemin := pma.Chemins[i]
		s.enregistrerVecteur(ctx, crack, host, "adminer", chemin, "client SQL ouvert sur "+chemin)
		return "ouvert sur " + chemin
	}
	return "absent"
}

// champLoginPma reconnait le formulaire d'authentification de phpMyAdmin.
var champLoginPma = regexp.MustCompile(`(?i)name="pma_username"`)

// decouvrirPma cherche un phpMyAdmin ouvert ou accessible par identifiants par defaut.
func (s *Scanner) decouvrirPma(ctx context.Context, crack store.Crack, host string, base *url.URL) string {
	for _, chemin := range pma.CheminsPma {
		adresse := base.Scheme + "://" + base.Host + chemin
		reponse, err := s.envoyerLimite(ctx, http.MethodGet, adresse, nil, nil, 512*1024)
		if err != nil || reponse.Status != 200 {
			continue
		}
		ouvert := pma.OuvertPma(reponse.Body)
		if !ouvert {
			if !champLoginPma.Match(reponse.Body) || !pma.Accessible(ctx, adresse) {
				continue
			}
		}
		etat := "ouvert"
		if !ouvert {
			etat = "accessible par identifiants par defaut"
		}
		s.enregistrerVecteur(ctx, crack, host, "pma", chemin, "phpMyAdmin "+etat+" sur "+chemin)
		return etat + " sur " + chemin
	}
	return "absent"
}

// decouvrirFormulaires explore les liens du meme hote sur deux niveaux et
// enregistre les pages portant un formulaire d'envoi de fichier.
func (s *Scanner) decouvrirFormulaires(ctx context.Context, crack store.Crack, host string, base *url.URL, budget *budgetRequetes, partagee *pagePartagee) string {
	const pagesMax = 25
	vus := map[string]bool{"/": true}
	frontiere := append([]string{"/"}, amorces(ctx, s, base)...)
	for _, amorce := range frontiere {
		vus[amorce] = true
	}
	total := 0
	formulaires := 0
	for profondeur := 0; profondeur < 2 && len(frontiere) > 0 && total < pagesMax; profondeur++ {
		var suivants []string
		for _, chemin := range frontiere {
			if ctx.Err() != nil || total >= pagesMax || !budget.prendre() {
				return fmt.Sprintf("%d pages, %d formulaire(s)", total, formulaires)
			}
			total++
			var reponse fuzz.Response
			var err error
			if chemin == "/" && partagee != nil {
				reponse, err = partagee.obtenir(ctx, s, base)
			} else {
				reponse, err = s.envoyerLimite(ctx, http.MethodGet, base.Scheme+"://"+base.Host+chemin, nil, nil, 512*1024)
			}
			if err != nil || reponse.Status != 200 {
				continue
			}
			if len(upload.Chercher(reponse.Body, base)) > 0 {
				s.enregistrerVecteur(ctx, crack, host, "formulaire", chemin, "formulaire d'envoi sur "+chemin)
				formulaires++
			}
			for _, lien := range liensPage(reponse.Body, base) {
				if vus[lien] {
					continue
				}
				vus[lien] = true
				if len(suivants) < 15 {
					suivants = append(suivants, lien)
				}
			}
		}
		frontiere = suivants
	}
	return fmt.Sprintf("%d pages, %d formulaire(s)", total, formulaires)
}

var lienMotif = regexp.MustCompile(`(?is)href\s*=\s*["\']([^"\'#]+)["\']`)

var extensionsInutiles = []string{".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".pdf", ".zip", ".gz", ".mp4", ".webp", ".avif"}

// liensPage extrait les chemins internes plausibles d'une page.
func liensPage(page []byte, base *url.URL) []string {
	var chemins []string
	for _, trouve := range lienMotif.FindAllSubmatch(page, 40) {
		reference := strings.TrimSpace(string(trouve[1]))
		minuscule := strings.ToLower(reference)
		if strings.HasPrefix(minuscule, "mailto:") || strings.HasPrefix(minuscule, "javascript:") || strings.HasPrefix(minuscule, "tel:") || strings.HasPrefix(minuscule, "data:") {
			continue
		}
		analyse, err := base.Parse(reference)
		if err != nil || analyse.Hostname() != base.Hostname() {
			continue
		}
		chemin := analyse.Path
		if chemin == "" || chemin == "/" {
			continue
		}
		inutile := false
		minusculeChemin := strings.ToLower(chemin)
		for _, mot := range []string{"logout", "deconnexion", "deconnecter", "signout", "sign-out"} {
			if strings.Contains(minusculeChemin, mot) {
				inutile = true
			}
		}
		for _, extension := range extensionsInutiles {
			if strings.HasSuffix(strings.ToLower(chemin), extension) {
				inutile = true
				break
			}
		}
		if inutile {
			continue
		}
		chemins = append(chemins, chemin)
	}
	return chemins
}

// davDisponible cherche une collection WebDAV ouverte et renvoie son chemin.
func (s *Scanner) davDisponible(ctx context.Context, base *url.URL) (string, string) {
	statuts := make([]int, len(upload.DavChemins))
	var attente sync.WaitGroup
	for i, chemin := range upload.DavChemins {
		attente.Add(1)
		go func(i int, chemin string) {
			defer attente.Done()
			adresse := base.Scheme + "://" + base.Host + chemin
			reponse, err := s.envoyerLimite(ctx, "PROPFIND", adresse, nil, map[string]string{"Depth": "0"}, 8192)
			if err != nil {
				return
			}
			statuts[i] = reponse.Status
		}(i, chemin)
	}
	attente.Wait()
	for i, statut := range statuts {
		if statut == 207 {
			return upload.DavChemins[i], "ouvert sur " + upload.DavChemins[i]
		}
	}
	return "", "absent"
}

// decouvrirEndpoints sonde les gestionnaires de fichiers connus.
func (s *Scanner) decouvrirEndpoints(ctx context.Context, crack store.Crack, host string, base *url.URL, budget *budgetRequetes) string {
	var trouves []string
	valides := make([]bool, len(upload.Endpoints))
	var attente sync.WaitGroup
	for i, endpoint := range upload.Endpoints {
		if !budget.prendre() {
			break
		}
		attente.Add(1)
		go func(i int, endpoint upload.Endpoint) {
			defer attente.Done()
			adresse := base.Scheme + "://" + base.Host + endpoint.Chemin + "?" + endpoint.Requete
			reponse, err := s.envoyerLimite(ctx, http.MethodGet, adresse, nil, nil, 512*1024)
			if err != nil || reponse.Status < 200 || reponse.Status > 299 {
				return
			}
			if !upload.Reconnaitre(endpoint, reponse.Body) {
				return
			}
			valides[i] = true
		}(i, endpoint)
	}
	attente.Wait()
	for i, valide := range valides {
		if !valide {
			continue
		}
		endpoint := upload.Endpoints[i]
		s.enregistrerVecteur(ctx, crack, host, endpoint.Type, endpoint.Chemin, "gestionnaire "+endpoint.Type+" detecte")
		trouves = append(trouves, endpoint.Type)
	}
	if len(trouves) == 0 {
		return "aucun"
	}
	return strings.Join(trouves, ",")
}

// budgetRequetes borne le nombre de requetes de decouverte par cible.
type budgetRequetes struct {
	mu    sync.Mutex
	max   int
	faits int
}

// prendre consomme une unite de budget, faux quand il est epuise.
func (b *budgetRequetes) prendre() bool {
	if b == nil || b.max <= 0 {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.faits >= b.max {
		return false
	}
	b.faits++
	return true
}

// DecouvrirVecteurs expose la decouverte de vecteurs aux outils de mesure.
func (s *Scanner) DecouvrirVecteurs(ctx context.Context, crack store.Crack, host string, base *url.URL) {
	s.decouvrirVecteurs(ctx, crack, host, base, &Stats{}, &budgetRequetes{}, nil)
}

// putDisponible ecrit un fichier temoin par PUT puis le retire.
func (s *Scanner) putDisponible(ctx context.Context, base *url.URL) (bool, string) {
	adresse := *base
	adresse.Path = fmt.Sprintf("/hydra-put-%d.txt", rand.Int63())
	adresse.RawPath = ""
	adresse.RawQuery = ""
	reponse, err := s.envoyerLimite(ctx, http.MethodPut, adresse.String(), []byte("hydra"), map[string]string{"Content-Type": "text/plain"}, 4096)
	if err != nil {
		return false, "injoignable"
	}
	if reponse.Status < 200 || reponse.Status > 299 {
		return false, fmt.Sprintf("refuse HTTP %d", reponse.Status)
	}
	_, _ = s.envoyerLimite(ctx, http.MethodDelete, adresse.String(), nil, nil, 4096)
	return true, "accepte"
}

func (s *Scanner) enregistrerVecteur(ctx context.Context, crack store.Crack, host, vecteur, chemin, preuve string) {
	rating := score.Score("upload-endpoint", "upload", 1)
	hit, err := s.store.UpsertHit(ctx, store.Hit{
		CrackID: crack.ID, UserID: crack.UserID, Host: host, Path: chemin,
		Vuln: "upload-endpoint", Service: "upload", SecretRedacted: preuve,
		SecretHash: s.store.Fingerprint("vecteur\x00" + host + "\x00" + vecteur + chemin),
		Status:     "valid", Points: rating.Points, CashScore: rating.Priority,
		Method: vecteur + ":" + chemin,
	})
	if err != nil {
		return
	}
	if s.OnHit != nil {
		s.OnHit(hit)
	}
}

// prefixesNuage liste les sous-dossiers ou une instance peut etre installee.
var prefixesNuage = []string{"", "/nuage/", "/nextcloud/", "/cloud/", "/owncloud/", "/fichiers/"}

// decouvrirNuage cherche une instance Nextcloud et un partage public ouvert.
func (s *Scanner) decouvrirNuage(ctx context.Context, crack store.Crack, host string, base *url.URL) string {
	prefixes := make([]string, len(prefixesNuage))
	for i, prefixe := range prefixesNuage {
		if prefixe == "" {
			prefixe = "/"
		}
		prefixes[i] = prefixe
	}
	type resultatNuage struct {
		prefixe string
		page    fuzz.Response
		ok      bool
	}
	gagne := make(chan resultatNuage, 1)
	var attente sync.WaitGroup
	for _, prefixe := range prefixes {
		attente.Add(1)
		go func(prefixe string) {
			defer attente.Done()
			adresse := base.Scheme + "://" + base.Host + prefixe + "status.php"
			reponse, err := s.envoyerLimite(ctx, http.MethodGet, adresse, nil, nil, 64*1024)
			if err != nil || reponse.Status != 200 || !nuage.EstNextcloud(reponse.Body) {
				return
			}
			accueil := base.Scheme + "://" + base.Host + prefixe
			page, err := s.envoyerLimite(ctx, http.MethodGet, accueil, nil, nil, 256*1024)
			if err != nil || page.Status != 200 {
				return
			}
			select {
			case gagne <- resultatNuage{prefixe: prefixe, page: page, ok: true}:
			default:
			}
		}(prefixe)
	}
	fini := make(chan struct{})
	go func() {
		attente.Wait()
		close(fini)
	}()
	var trouve resultatNuage
	select {
	case trouve = <-gagne:
	case <-fini:
		select {
		case trouve = <-gagne:
		default:
		}
	}
	if !trouve.ok {
		return "absent"
	}
	prefixe := trouve.prefixe
	jetons := nuage.Jetons(trouve.page.Body)
	for _, ajoute := range strings.Split(s.store.StringSetting(ctx, "nuage_jetons", ""), ",") {
		if ajoute = strings.TrimSpace(ajoute); ajoute != "" {
			jetons = append(jetons, ajoute)
		}
	}
	limite := len(jetons)
	if limite > 5 {
		limite = 5
	}
	ouverts := make([]bool, limite)
	var partages sync.WaitGroup
	for i := 0; i < limite; i++ {
		partages.Add(1)
		go func(i int) {
			defer partages.Done()
			ouverts[i] = nuage.PartageOuvert(ctx, base.Scheme+"://"+base.Host+prefixe, jetons[i])
		}(i)
	}
	partages.Wait()
	for i := 0; i < limite; i++ {
		if !ouverts[i] {
			continue
		}
		jeton := jetons[i]
		chemin := prefixe + "public.php/dav/files/" + jeton + "/"
		s.enregistrerVecteur(ctx, crack, host, "nuage", chemin, "partage Nextcloud public "+jeton)
		return "partage ouvert " + jeton
	}
	return "instance sans partage ouvert"
}

// epuise indique que le budget est consomme.
func (b *budgetRequetes) epuise() bool {
	if b == nil || b.max <= 0 {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.faits >= b.max
}
