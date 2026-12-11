// runMoisson decouvre des domaines a partir d'un mot cle ou d'un domaine
// racine, puis ne garde que ceux qui resolvent en DNS.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"hydra/internal/store"
)

// paysTLD associe un code pays a son extension.
var paysTLD = map[string]string{
	"fr": "fr", "be": "be", "ch": "ch", "lu": "lu", "ca": "ca", "ma": "ma", "dz": "dz",
	"tn": "tn", "sn": "sn", "ci": "ci", "cm": "cm", "us": "us", "gb": "uk", "uk": "uk",
	"ie": "ie", "de": "de", "at": "at", "es": "es", "it": "it", "pt": "pt", "nl": "nl",
	"dk": "dk", "se": "se", "no": "no", "fi": "fi", "pl": "pl", "cz": "cz", "sk": "sk",
	"hu": "hu", "ro": "ro", "bg": "bg", "gr": "gr", "tr": "tr", "ru": "ru", "ua": "ua",
	"br": "br", "ar": "ar", "mx": "mx", "cl": "cl", "co": "co", "pe": "pe", "au": "au",
	"nz": "nz", "za": "za", "eg": "eg", "sa": "sa", "ae": "ae", "il": "il", "in": "in",
	"id": "id", "th": "th", "vn": "vn", "jp": "jp", "kr": "kr", "cn": "cn", "hk": "hk",
	"sg": "sg", "my": "my", "ph": "ph",
}

// prefixes essayes devant un domaine racine.
var prefixes = []string{
	"www", "m", "mobile", "mail", "smtp", "webmail", "imap", "pop", "ftp", "cpanel",
	"webdisk", "autodiscover", "autoconfig", "ns1", "ns2", "dns1", "dns2", "vpn",
	"remote", "admin", "portal", "extranet", "intranet", "api", "app", "dev", "test",
	"staging", "preprod", "demo", "shop", "store", "blog", "news", "support", "help",
	"lab", "labo", "recette", "lab", "labo", "recette", "docs", "cdn", "static", "media", "img", "files", "download", "cloud", "git",
	"gitlab", "jenkins", "ci", "monitoring", "status", "secure", "sso", "auth", "login",
}

func runMoisson(args []string) error {
	jeu := flag.NewFlagSet("moisson", flag.ContinueOnError)
	mot := jeu.String("mot", "", "mot cle ou domaine racine")
	sortie := jeu.String("sortie", "", "fichier de sortie (defaut: sortie standard)")
	limite := jeu.Int("limite", 500, "nombre maximal de domaines retenus")
	tlds := jeu.String("tlds", "fr,com,net,org,eu,be,ch,ca,io,co,info,biz,shop,store,app,dev,xyz,online,site,tech,pro,cloud,agency,studio,paris,quebec,swiss,work,life,world,network,digital,email,media", "extensions essayees pour un mot cle")
	sousDomaines := jeu.Bool("sous-domaines", true, "enumere aussi les sous-domaines d'un domaine racine")
	dedup := jeu.Bool("dedup", true, "ignore les domaines deja presents dans une liste du compte")
	vivants := jeu.Bool("vivants", false, "ne garder que les hotes qui repondent en HTTP ou HTTPS")
	profondeur := jeu.Int("profondeur", 0, "nombre maximal d'etiquettes (0 = illimite, 2 = domaine et un sous-domaine)")
	pays := jeu.String("pays", "", "codes pays separes par des virgules (fr,be,ch) ou tous")
	depuis := jeu.String("depuis", "", "fichier ou - pour l'entree standard: extrait les domaines du texte")
	nomListe := jeu.String("liste", "", "cree une liste HYDRA avec les domaines trouves")
	donnees := jeu.String("data", "/var/lib/hydra", "repertoire de donnees pour -liste")
	identite := jeu.String("identite", "admin", "proprietaire de la liste pour -liste")
	if err := jeu.Parse(args); err != nil {
		return err
	}
	autorises := map[string]bool{}
	for _, code := range strings.Split(strings.ToLower(*pays), ",") {
		code = strings.TrimSpace(code)
		if code == "" || code == "tous" || code == "*" {
			continue
		}
		tld, ok := paysTLD[code]
		if !ok {
			return fmt.Errorf("pays inconnu: %s", code)
		}
		autorises[tld] = true
	}

	graine := nettoyer(*mot)
	if graine == "" && *depuis == "" {
		return fmt.Errorf("-mot ou -depuis requis")
	}

	var candidats []string
	if *depuis != "" {
		texte, err := lire(*depuis)
		if err != nil {
			return err
		}
		candidats = append(candidats, extraire(texte)...)
	}
	racine := graine != "" && strings.Contains(graine, ".")
	if graine == "" {
		// uniquement l'extraction
	} else if racine {
		candidats = append(candidats, graine)
		candidats = append(candidats, depuisSources(graine)...)
		if *sousDomaines {
			for _, prefixe := range prefixes {
				candidats = append(candidats, prefixe+"."+graine)
			}
		}
	} else {
		listeTLD := *tlds
		if len(autorises) > 0 {
			var choisis []string
			for tld := range autorises {
				choisis = append(choisis, tld)
			}
			sort.Strings(choisis)
			listeTLD = strings.Join(choisis, ",")
		}
		for _, tld := range strings.Split(listeTLD, ",") {
			tld = strings.TrimSpace(tld)
			if tld != "" {
				candidats = append(candidats, graine+"."+tld)
			}
		}
		candidats = append(candidats, depuisSources(graine)...)
	}

	candidats = nettoyerListe(candidats, graine, racine, autorises, *profondeur)
	valides := valider(candidats, *limite)
	if !racine && graine != "" && *sousDomaines && len(valides) > 0 {
		var expansion []string
		for i, trouve := range valides {
			if i >= 10 || len(expansion) >= 3000 {
				break
			}
			expansion = append(expansion, depuisSources(trouve)...)
		}
		expansion = nettoyerListe(expansion, "", true, autorises, *profondeur)
		valides = append(valides, valider(expansion, *limite)...)
	}
	valides = uniques(valides, *limite)
	if *vivants {
		valides = filtrerVivants(valides)
	}
	if len(valides) == 0 {
		return fmt.Errorf("aucun domaine retenu pour %q", graine)
	}

	var st *store.Store
	if *nomListe != "" {
		ouvert, err := store.Open(context.Background(), *donnees)
		if err != nil {
			return err
		}
		defer ouvert.Close()
		st = ouvert
		utilisateur, err := st.UserByIdentity(context.Background(), *identite)
		if err != nil {
			return err
		}
		if deja, err := st.TargetSet(context.Background(), utilisateur.ID); *dedup && err == nil && len(deja) > 0 {
			var nouveaux []string
			for _, nom := range valides {
				if _, connu := deja[nom]; !connu {
					nouveaux = append(nouveaux, nom)
				}
			}
			if ignores := len(valides) - len(nouveaux); ignores > 0 {
				fmt.Printf("%d deja connus ignores\n", ignores)
			}
			valides = nouveaux
		}
		if len(valides) == 0 {
			fmt.Println("aucun nouveau domaine")
			return nil
		}
	}

	contenu := strings.Join(valides, "\n") + "\n"
	if *sortie == "" {
		fmt.Print(contenu)
	} else if err := os.WriteFile(*sortie, []byte(contenu), 0o644); err != nil {
		return err
	} else {
		fmt.Printf("%d domaines ecrits dans %s\n", len(valides), *sortie)
	}

	if st != nil {
		utilisateur, err := st.UserByIdentity(context.Background(), *identite)
		if err != nil {
			return err
		}
		liste, err := st.CreateList(context.Background(), utilisateur.ID, *nomListe, "L7", valides, true)
		if err != nil {
			return err
		}
		fmt.Printf("%d domaines ajoutes a la liste %d (%s)\n", len(valides), liste.ID, liste.Name)
	}
	return nil
}

var domaineMotif = regexp.MustCompile(`(?i)[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+`)

// extraire releve tous les domaines d'un texte quelconque.
func extraire(texte []byte) []string {
	return domaineMotif.FindAllString(strings.ToLower(string(texte)), -1)
}

// lire charge un fichier, ou l'entree standard pour "-".
func lire(chemin string) ([]byte, error) {
	if chemin == "-" {
		return io.ReadAll(io.LimitReader(os.Stdin, 32*1024*1024))
	}
	return os.ReadFile(chemin)
}

// nettoyer ramene une saisie a un nom d'hote nu, sans schema ni chemin.
func nettoyer(brut string) string {
	brut = strings.TrimSpace(strings.ToLower(brut))
	brut = strings.TrimPrefix(brut, "https://")
	brut = strings.TrimPrefix(brut, "http://")
	if i := strings.IndexAny(brut, "/?#"); i >= 0 {
		brut = brut[:i]
	}
	if hote, _, err := net.SplitHostPort(brut); err == nil {
		brut = hote
	}
	brut = strings.TrimPrefix(brut, "*.")
	return strings.TrimSuffix(strings.TrimSpace(brut), ".")
}

// nettoyerListe filtre, dedoublonne et borne les candidats.
func nettoyerListe(candidats []string, graine string, racine bool, autorises map[string]bool, profondeur int) []string {
	vus := map[string]struct{}{}
	var propres []string
	for _, brut := range candidats {
		nom := nettoyer(brut)
		if nom == "" || strings.Contains(nom, " ") || len(nom) > 253 || !strings.Contains(nom, ".") {
			continue
		}
		if profondeur > 0 && strings.Count(nom, ".")+1 > profondeur {
			continue
		}
		if graine != "" && !strings.Contains(nom, graine) {
			continue
		}
		if len(autorises) > 0 {
			if !autorises[nom[strings.LastIndex(nom, ".")+1:]] {
				continue
			}
		}
		if graine != "" && !racine && strings.Count(nom, ".") != 1 {
			continue
		}
		if _, deja := vus[nom]; deja {
			continue
		}
		vus[nom] = struct{}{}
		propres = append(propres, nom)
		if len(propres) >= 5000 {
			break
		}
	}
	return propres
}

// filtrerVivants ne garde que les hotes qui repondent sur 443 ou 80.
func filtrerVivants(noms []string) []string {
	client := &http.Client{Timeout: 6 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	taches := make(chan string)
	var mu sync.Mutex
	var gardes []string
	var attente sync.WaitGroup
	for i := 0; i < 20; i++ {
		attente.Add(1)
		go func() {
			defer attente.Done()
			for nom := range taches {
				vivant := false
				for _, schema := range []string{"https", "http"} {
					reponse, err := client.Get(schema + "://" + nom + "/")
					if err == nil {
						reponse.Body.Close()
						vivant = true
						break
					}
				}
				if vivant {
					mu.Lock()
					gardes = append(gardes, nom)
					mu.Unlock()
				}
			}
		}()
	}
	for _, nom := range noms {
		taches <- nom
	}
	close(taches)
	attente.Wait()
	sort.Strings(gardes)
	return gardes
}

// uniques trie, dedoublonne et borne une liste finale.
func uniques(noms []string, limite int) []string {
	vus := map[string]struct{}{}
	var propres []string
	for _, nom := range noms {
		if _, deja := vus[nom]; deja {
			continue
		}
		vus[nom] = struct{}{}
		propres = append(propres, nom)
	}
	sort.Strings(propres)
	if limite > 0 && len(propres) > limite {
		propres = propres[:limite]
	}
	return propres
}

// valider ne conserve que les noms qui resolvent, avec un parallelisme borne.
func valider(candidats []string, limite int) []string {
	taches := make(chan string)
	var mu sync.Mutex
	var valides []string
	var attente sync.WaitGroup
	for i := 0; i < 20; i++ {
		attente.Add(1)
		go func() {
			defer attente.Done()
			for nom := range taches {
				if resout(nom) {
					mu.Lock()
					valides = append(valides, nom)
					mu.Unlock()
				}
			}
		}()
	}
	for _, nom := range candidats {
		taches <- nom
	}
	close(taches)
	attente.Wait()
	sort.Strings(valides)
	if limite > 0 && len(valides) > limite {
		valides = valides[:limite]
	}
	return valides
}

func resout(nom string) bool {
	ctx, annuler := context.WithTimeout(context.Background(), 3*time.Second)
	defer annuler()
	adresses, err := net.DefaultResolver.LookupHost(ctx, nom)
	return err == nil && len(adresses) > 0
}

// depuisSources interroge les sources disponibles et borne le total.
func depuisSources(mot string) []string {
	var noms []string
	for _, source := range []func(string) []string{depuisCertspotter, depuisCrt} {
		noms = append(noms, source(mot)...)
		if len(noms) >= 3000 {
			break
		}
	}
	return noms
}

// depuisCertspotter interroge l'API publique certspotter.
func depuisCertspotter(mot string) []string {
	adresse := "https://api.certspotter.com/v1/issuances?domain=" + url.QueryEscape(mot) + "&include_subdomains=true&expand=dns_names"
	client := &http.Client{Timeout: 20 * time.Second}
	reponse, err := client.Get(adresse)
	if err != nil {
		return nil
	}
	defer reponse.Body.Close()
	if reponse.StatusCode != http.StatusOK {
		return nil
	}
	corps, err := io.ReadAll(io.LimitReader(reponse.Body, 8*1024*1024))
	if err != nil {
		return nil
	}
	var entrees []struct {
		Noms []string `json:"dns_names"`
	}
	if err := json.Unmarshal(corps, &entrees); err != nil {
		return nil
	}
	var noms []string
	for _, entree := range entrees {
		noms = append(noms, entree.Noms...)
	}
	return noms
}

// depuisCrt interroge la transparence des certificats.
func depuisCrt(mot string) []string {
	adresse := "https://crt.sh/?q=%25." + url.QueryEscape(mot) + "&output=json"
	client := &http.Client{Timeout: 25 * time.Second}
	reponse, err := client.Get(adresse)
	if err != nil {
		return nil
	}
	defer reponse.Body.Close()
	if reponse.StatusCode != http.StatusOK {
		return nil
	}
	corps, err := io.ReadAll(io.LimitReader(reponse.Body, 8*1024*1024))
	if err != nil {
		return nil
	}
	var entrees []struct {
		Nom string `json:"name_value"`
	}
	if err := json.Unmarshal(corps, &entrees); err != nil {
		return nil
	}
	var noms []string
	for _, entree := range entrees {
		for _, nom := range strings.Split(entree.Nom, "\n") {
			noms = append(noms, nom)
		}
	}
	return noms
}
