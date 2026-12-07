package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"

	"hydra/internal/ftp"
	"hydra/internal/mailer"
	"hydra/internal/store"
)

func main() {
	ctx := context.Background()
	st, err := store.Open(ctx, "/var/lib/hydra")
	if err != nil {
		log.Fatal(err)
	}
	defer st.Close()
	hits, err := st.Hits(ctx, 0, "", "", "lab.securedosc.work", 200)
	if err != nil {
		log.Fatal(err)
	}
	var hote, user, pass string
	for _, h := range hits {
		nom, _, _ := strings.Cut(h.SecretRedacted, "=")
		valeur, err := st.Decrypt(h.SecretEnc)
		if err != nil || valeur == "" {
			continue
		}
		switch {
		case strings.HasPrefix(nom, "FTP_HOST"):
			hote = valeur
		case strings.HasPrefix(nom, "FTP_USER"):
			user = valeur
		case strings.HasPrefix(nom, "FTP_PASS"):
			pass = valeur
		}
	}
	if hote == "" || user == "" || pass == "" {
		log.Fatal("identifiants incomplets")
	}
	ftp.Port = "2121"
	preuves := mailer.Preuves{Hote: hote, Utilisateur: user, Secret: pass}
	lien, err := mailer.Deployer(ctx, "lab.securedosc.work", preuves)
	fmt.Printf("deployer (ftp casse): %q err=%v\n", lien, err)
	if err != nil {
		return
	}
	reponse, err := http.Get(lien)
	if err == nil {
		corps, _ := io.ReadAll(io.LimitReader(reponse.Body, 60))
		reponse.Body.Close()
		fmt.Printf("verif: http=%d corps=%q\n", reponse.StatusCode, strings.TrimSpace(string(corps)))
	}
	u, _ := url.Parse(lien)
	mailer.Supprimer(preuves, u.Path)
	reponse, err = http.Get(lien)
	if err == nil {
		fmt.Printf("apres suppression: http=%d\n", reponse.StatusCode)
		reponse.Body.Close()
	}
}
