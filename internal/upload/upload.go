package upload

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Formulaire décrit un envoi de fichier exploitable.
type Formulaire struct {
	Action string
	Champ  string
	Caches map[string]string
}

var (
	blocForm    = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	baliseInput = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	attributs   = regexp.MustCompile(`(?is)([a-z_]+)\s*=\s*["']([^"']*)["']`)
)

func lireAttributs(balise string) map[string]string {
	lu := map[string]string{}
	for _, trouve := range attributs.FindAllStringSubmatch(balise, -1) {
		lu[strings.ToLower(trouve[1])] = trouve[2]
	}
	return lu
}

// Chercher relève les formulaires multipart contenant un champ fichier.
func Chercher(page []byte, base *url.URL) []Formulaire {
	var trouves []Formulaire
	for _, bloc := range blocForm.FindAllStringSubmatch(string(page), -1) {
		form := lireAttributs(bloc[1])
		contenu := bloc[2]
		if !strings.Contains(strings.ToLower(form["enctype"]), "multipart") {
			continue
		}
		action, err := base.Parse(form["action"])
		if err != nil {
			continue
		}
		champ := ""
		caches := map[string]string{}
		for _, entree := range baliseInput.FindAllString(contenu, -1) {
			champs := lireAttributs(entree)
			if champs["name"] == "" {
				continue
			}
			switch strings.ToLower(champs["type"]) {
			case "file":
				if champ == "" {
					champ = champs["name"]
				}
			case "hidden":
				caches[champs["name"]] = champs["value"]
			}
		}
		if champ == "" {
			continue
		}
		trouves = append(trouves, Formulaire{Action: action.String(), Champ: champ, Caches: caches})
	}
	return trouves
}

// Deposer envoie le fichier et renvoie le chemin public trouvé, sinon vide.
func Deposer(ctx context.Context, formulaire Formulaire, nom string, contenu []byte) (string, error) {
	var corps bytes.Buffer
	ecrivain := multipart.NewWriter(&corps)
	partie, err := ecrivain.CreateFormFile(formulaire.Champ, nom)
	if err != nil {
		return "", err
	}
	if _, err := partie.Write(contenu); err != nil {
		return "", err
	}
	for cle, valeur := range formulaire.Caches {
		_ = ecrivain.WriteField(cle, valeur)
	}
	if err := ecrivain.Close(); err != nil {
		return "", err
	}
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Timeout: 30 * time.Second, Jar: jar}
	// Une visite prealable fixe les cookies de session ou de jeton attendus
	// par le formulaire ; le jar les rejoue sur l'envoi.
	if visite, err := client.Get(formulaire.Action); err == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(visite.Body, 64*1024))
		visite.Body.Close()
	}
	demande, err := http.NewRequestWithContext(ctx, http.MethodPost, formulaire.Action, &corps)
	if err != nil {
		return "", err
	}
	demande.Header.Set("Content-Type", ecrivain.FormDataContentType())
	reponse, err := client.Do(demande)
	if err != nil {
		return "", err
	}
	defer reponse.Body.Close()
	page, _ := io.ReadAll(io.LimitReader(reponse.Body, 256*1024))
	adresse, _ := url.Parse(formulaire.Action)
	// Recherche directe du nom déposé dans la réponse.
	motif := regexp.MustCompile(`(?i)[a-z0-9_./-]*` + regexp.QuoteMeta(nom))
	for _, candidat := range motif.FindAllString(string(page), 8) {
		if !strings.Contains(candidat, "/") {
			continue
		}
		if resolu, err := adresse.Parse(candidat); err == nil {
			return resolu.String(), nil
		}
	}
	if emplacement := reponse.Header.Get("Location"); emplacement != "" {
		if resolu, err := adresse.Parse(emplacement); err == nil {
			return resolu.String(), nil
		}
	}
	return "", fmt.Errorf("chemin du fichier introuvable")
}
