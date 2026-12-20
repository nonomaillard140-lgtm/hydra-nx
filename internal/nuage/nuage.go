// Package nuage detecte les partages publics Nextcloud et y depose des fichiers.
package nuage

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// Chemin de detection de l'instance.
const Chemin = "/status.php"

var marque = regexp.MustCompile(`"productname"\s*:\s*"Nextcloud"`)
var jetonPartage = regexp.MustCompile(`/s/([A-Za-z0-9]{8,})`)

func client() *http.Client {
	return &http.Client{Timeout: 15 * time.Second}
}

// EstNextcloud indique que la reponse provient d'une instance Nextcloud installee.
func EstNextcloud(corps []byte) bool {
	texte := string(corps)
	return marque.MatchString(texte) && strings.Contains(texte, `"installed":true`)
}

// Jetons extrait les jetons de partage public presents dans une page.
func Jetons(corps []byte) []string {
	vus := map[string]bool{}
	liste := make([]string, 0, 4)
	for _, trouve := range jetonPartage.FindAllSubmatch(corps, -1) {
		jeton := string(trouve[1])
		if vus[jeton] {
			continue
		}
		vus[jeton] = true
		liste = append(liste, jeton)
	}
	return liste
}

// PartageOuvert indique que le partage repond aux requetes DAV anonymes.
func PartageOuvert(ctx context.Context, base, jeton string) bool {
	adresse := base + "/public.php/dav/files/" + jeton + "/"
	demande, err := http.NewRequestWithContext(ctx, "PROPFIND", adresse, nil)
	if err != nil {
		return false
	}
	demande.Header.Set("Depth", "0")
	reponse, err := client().Do(demande)
	if err != nil {
		return false
	}
	defer reponse.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(reponse.Body, 32*1024))
	return reponse.StatusCode == 207
}

// Ecrire depose un fichier dans le partage public.
func Ecrire(ctx context.Context, base, jeton, nom string, contenu []byte) error {
	adresse := base + "/public.php/dav/files/" + jeton + "/" + nom
	demande, err := http.NewRequestWithContext(ctx, http.MethodPut, adresse, strings.NewReader(string(contenu)))
	if err != nil {
		return err
	}
	demande.Header.Set("Content-Type", "application/octet-stream")
	reponse, err := client().Do(demande)
	if err != nil {
		return err
	}
	defer reponse.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(reponse.Body, 32*1024))
	if reponse.StatusCode >= 300 {
		return fmt.Errorf("depot en HTTP %d", reponse.StatusCode)
	}
	return nil
}

// Supprimer retire le fichier depose.
func Supprimer(ctx context.Context, base, jeton, nom string) error {
	adresse := base + "/public.php/dav/files/" + jeton + "/" + nom
	demande, err := http.NewRequestWithContext(ctx, http.MethodDelete, adresse, nil)
	if err != nil {
		return err
	}
	reponse, err := client().Do(demande)
	if err != nil {
		return err
	}
	defer reponse.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(reponse.Body, 32*1024))
	if reponse.StatusCode >= 300 && reponse.StatusCode != 404 {
		return fmt.Errorf("suppression en HTTP %d", reponse.StatusCode)
	}
	return nil
}
