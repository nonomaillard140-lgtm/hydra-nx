// banc mesure la decouverte et le depot sur des configurations connues.
package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"hydra/internal/mailer"
	"hydra/internal/scan"
	"hydra/internal/store"
)

type cas struct {
	nom           string
	vecteur       string
	deploiementOK bool
	montage       func() *httptest.Server
}

const source = "<?php echo 'missing'; ?>"

func repondre(w http.ResponseWriter, code int, corps string) {
	w.WriteHeader(code)
	_, _ = io.WriteString(w, corps)
}

func serveur(h http.HandlerFunc) *httptest.Server {
	return httptest.NewServer(h)
}

func fichiers() map[string]string {
	return map[string]string{}
}

func lireFichier(fichiers map[string]string, w http.ResponseWriter, r *http.Request) bool {
	corps, ok := fichiers[r.URL.Path]
	if !ok {
		return false
	}
	if strings.HasSuffix(r.URL.Path, ".php") || strings.HasSuffix(r.URL.Path, ".phtml") {
		repondre(w, http.StatusOK, corps)
	} else {
		repondre(w, http.StatusOK, corps)
	}
	return true
}

func main() {
	mailer.Schema = "http"
	ctx := context.Background()

	casListe := []cas{
		{nom: "PUT ouvert", vecteur: "put", deploiementOK: true, montage: func() *httptest.Server {
			stock := fichiers()
			return serveur(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case http.MethodPut:
					corps, _ := io.ReadAll(r.Body)
					stock[r.URL.Path] = string(corps)
					repondre(w, http.StatusCreated, "")
				case http.MethodDelete:
					delete(stock, r.URL.Path)
					repondre(w, http.StatusNoContent, "")
				default:
					servirExecute(stock, w, r)
				}
			})
		}},
		{nom: "PUT refuse", montage: func() *httptest.Server {
			return serveur(func(w http.ResponseWriter, r *http.Request) { repondre(w, http.StatusMethodNotAllowed, "") })
		}},
		{nom: "PUT extensions filtrees", vecteur: "put", deploiementOK: true, montage: func() *httptest.Server {
			stock := fichiers()
			return serveur(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case http.MethodPut:
					if strings.HasSuffix(r.URL.Path, ".php") || strings.HasSuffix(r.URL.Path, ".php.jpg") {
						repondre(w, http.StatusForbidden, "")
						return
					}
					corps, _ := io.ReadAll(r.Body)
					stock[r.URL.Path] = string(corps)
					repondre(w, http.StatusCreated, "")
				case http.MethodDelete:
					delete(stock, r.URL.Path)
					repondre(w, http.StatusNoContent, "")
				default:
					servirExecute(stock, w, r)
				}
			})
		}},
		{nom: "serveur menteur", vecteur: "put", deploiementOK: false, montage: func() *httptest.Server {
			return serveur(func(w http.ResponseWriter, r *http.Request) { repondre(w, http.StatusOK, "<html>rien</html>") })
		}},
		{nom: "WebDAV ouvert", vecteur: "dav", deploiementOK: true, montage: func() *httptest.Server {
			stock := fichiers()
			return serveur(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case "PROPFIND":
					if strings.HasPrefix(r.URL.Path, "/dav") {
						repondre(w, 207, "")
						return
					}
					repondre(w, http.StatusNotFound, "")
				case http.MethodPut:
					corps, _ := io.ReadAll(r.Body)
					stock[r.URL.Path] = string(corps)
					repondre(w, http.StatusCreated, "")
				case http.MethodDelete:
					delete(stock, r.URL.Path)
					repondre(w, http.StatusNoContent, "")
				default:
					servirExecute(stock, w, r)
				}
			})
		}},
		{nom: "WebDAV refuse", montage: func() *httptest.Server {
			return serveur(func(w http.ResponseWriter, r *http.Request) { repondre(w, http.StatusMethodNotAllowed, "") })
		}},
		{nom: "elFinder", vecteur: "elfinder:/elfinder/php/connector.minimal.php", deploiementOK: true, montage: func() *httptest.Server {
			stock := fichiers()
			return serveur(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.Contains(r.URL.Path, "connector.minimal.php") && r.Method == http.MethodGet:
					repondre(w, http.StatusOK, `{"cwd":"/","uplMaxSize":"2M"}`)
				case strings.Contains(r.URL.Path, "connector.minimal.php") && r.Method == http.MethodPost:
					_ = r.ParseMultipartForm(1 << 20)
					nom := "inconnu.php"
					for cle := range r.MultipartForm.File {
						if len(r.MultipartForm.File[cle]) > 0 {
							nom = r.MultipartForm.File[cle][0].Filename
						}
					}
					stock["/"+nom] = source
					repondre(w, http.StatusOK, `{"added":[{"name":"`+nom+`"}]}`)
				default:
					servirExecute(stock, w, r)
				}
			})
		}},
		{nom: "KCFinder", vecteur: "kcfinder:/kcfinder/browse.php", deploiementOK: true, montage: func() *httptest.Server {
			stock := fichiers()
			return serveur(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.Contains(r.URL.Path, "browse.php") && r.Method == http.MethodGet:
					repondre(w, http.StatusOK, `<script src="/kcfinder/js/"></script>`)
				case strings.Contains(r.URL.Path, "browse.php") && r.Method == http.MethodPost:
					_ = r.ParseMultipartForm(1 << 20)
					nom := "inconnu.php"
					for cle := range r.MultipartForm.File {
						if len(r.MultipartForm.File[cle]) > 0 {
							nom = r.MultipartForm.File[cle][0].Filename
						}
					}
					stock["/upload/"+nom] = source
					repondre(w, http.StatusOK, `{"files":[{"url":"/upload/`+nom+`"}]}`)
				default:
					servirExecute(stock, w, r)
				}
			})
		}},
		{nom: "FCKeditor", vecteur: "fckeditor:/fckeditor/editor/filemanager/connectors/php/connector.php", deploiementOK: true, montage: func() *httptest.Server {
			stock := fichiers()
			return serveur(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.Contains(r.URL.Path, "connector.php") && r.Method == http.MethodGet:
					repondre(w, http.StatusOK, `<Connector resourceType="File"></Connector>`)
				case strings.Contains(r.URL.Path, "connector.php") && r.Method == http.MethodPost:
					_ = r.ParseMultipartForm(1 << 20)
					nom := "inconnu.php"
					for cle := range r.MultipartForm.File {
						if len(r.MultipartForm.File[cle]) > 0 {
							nom = r.MultipartForm.File[cle][0].Filename
						}
					}
					stock["/userfiles/"+nom] = source
					repondre(w, http.StatusOK, `<Connector><Url>/userfiles/`+nom+`</Url></Connector>`)
				default:
					servirExecute(stock, w, r)
				}
			})
		}},
		{nom: "formulaire avec session", vecteur: "formulaire:/contact.php", deploiementOK: true, montage: func() *httptest.Server {
			stock := fichiers()
			return serveur(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/":
					repondre(w, http.StatusOK, `<a href="/contact.php">contact</a>`)
				case r.URL.Path == "/contact.php":
					http.SetCookie(w, &http.Cookie{Name: "sid", Value: "s", Path: "/"})
					repondre(w, http.StatusOK, `<form action="/envoi.php" method="post" enctype="multipart/form-data"><input type="file" name="f"></form>`)
				case r.URL.Path == "/envoi.php" && r.Method == http.MethodGet:
					http.SetCookie(w, &http.Cookie{Name: "sid", Value: "s", Path: "/"})
					repondre(w, http.StatusOK, "")
				case r.URL.Path == "/envoi.php" && r.Method == http.MethodPost:
					if _, err := r.Cookie("sid"); err != nil {
						repondre(w, http.StatusForbidden, "")
						return
					}
					_ = r.ParseMultipartForm(1 << 20)
					nom := "inconnu.php"
					for cle := range r.MultipartForm.File {
						if len(r.MultipartForm.File[cle]) > 0 {
							nom = r.MultipartForm.File[cle][0].Filename
						}
					}
					stock["/files/"+nom] = source
					repondre(w, http.StatusOK, `<a href="/files/`+nom+`">lien</a>`)
				default:
					servirExecute(stock, w, r)
				}
			})
		}},
		{nom: "phpMyAdmin php coupe", vecteur: "pma:/pma/", deploiementOK: true, montage: func() *httptest.Server {
			stock := fichiers()
			return serveur(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/pma/":
					repondre(w, http.StatusOK, `phpMyAdmin <input type="hidden" name="token" value="p2">`)
				case r.URL.Path == "/pma/index.php" && r.URL.Query().Get("route") == "/sql":
					_ = r.ParseForm()
					requete := r.PostFormValue("sql_query")
					debut := strings.Index(requete, "SELECT '")
					marque := "' INTO OUTFILE '"
					fin := strings.Index(requete, marque)
					if debut < 0 || fin < 0 {
						repondre(w, http.StatusOK, "Erreur : requete invalide")
						return
					}
					contenu := requete[debut+len("SELECT '") : fin]
					chemin := strings.SplitN(requete[fin+len(marque):], "'", 2)[0]
					stock["/"+chemin[strings.LastIndex(chemin, "/")+1:]] = contenu
					repondre(w, http.StatusOK, "Requete executee avec succes")
				default:
					if _, coupe := stock["/.htaccess"]; !coupe && (strings.HasSuffix(r.URL.Path, ".php") || strings.HasSuffix(r.URL.Path, ".phtml")) {
						if _, existe := stock[r.URL.Path]; existe {
							repondre(w, http.StatusOK, string(source))
							return
						}
					}
					servirExecute(stock, w, r)
				}
			})
		}},
		{nom: "Adminer ouvert", vecteur: "adminer:/adminer.php", deploiementOK: true, montage: func() *httptest.Server {
			stock := fichiers()
			return serveur(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/adminer.php" && r.Method == http.MethodGet:
					repondre(w, http.StatusOK, `<html>Adminer <input type="hidden" name="token" value="j1"></html>`)
				case r.URL.Path == "/adminer.php" && r.Method == http.MethodPost:
					_ = r.ParseForm()
					requete := r.FormValue("sql")
					debut := strings.Index(requete, "OUTFILE '")
					if debut < 0 {
						repondre(w, http.StatusOK, `<div class="error">erreur</div>`)
						return
					}
					chemin := strings.SplitN(requete[debut+len("OUTFILE '"):], "'", 2)[0]
					stock["/"+chemin[strings.LastIndex(chemin, "/")+1:]] = source
					repondre(w, http.StatusOK, `<div class="message">Query OK</div>`)
				default:
					servirExecute(stock, w, r)
				}
			})
		}},
		{nom: "phpMyAdmin par identifiants", vecteur: "pma:/pma/", deploiementOK: true, montage: func() *httptest.Server {
			stock := fichiers()
			return serveur(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/pma/" && r.Method == http.MethodGet:
					if _, err := r.Cookie("pma"); err == nil {
						repondre(w, http.StatusOK, `phpMyAdmin <input type="hidden" name="token" value="p2">`)
						return
					}
					repondre(w, http.StatusOK, `<form method="post" action="index.php">phpMyAdmin <input type="hidden" name="token" value="p1"><input type="hidden" name="server" value="1"><input name="pma_username"><input name="pma_password" type="password"></form>`)
				case r.URL.Path == "/pma/index.php" && r.URL.Query().Get("route") == "/sql":
					_ = r.ParseForm()
					requete := r.PostFormValue("sql_query")
					debut := strings.Index(requete, "SELECT '")
					marque := "' INTO OUTFILE '"
					fin := strings.Index(requete, marque)
					if debut < 0 || fin < 0 {
						repondre(w, http.StatusOK, "Erreur : requete invalide")
						return
					}
					contenu := requete[debut+len("SELECT '") : fin]
					chemin := strings.SplitN(requete[fin+len(marque):], "'", 2)[0]
					stock["/"+chemin[strings.LastIndex(chemin, "/")+1:]] = contenu
					repondre(w, http.StatusOK, "Requete executee avec succes")
				case r.URL.Path == "/pma/index.php" && r.Method == http.MethodPost:
					_ = r.ParseForm()
					if r.PostFormValue("pma_username") != "root" || r.PostFormValue("pma_password") != "" {
						repondre(w, http.StatusOK, `<form>phpMyAdmin <input name="pma_username"></form>`)
						return
					}
					http.SetCookie(w, &http.Cookie{Name: "pma", Value: "1", Path: "/"})
					repondre(w, http.StatusOK, `phpMyAdmin <input type="hidden" name="token" value="p2">`)
				default:
					servirExecute(stock, w, r)
				}
			})
		}},
		{nom: "phpMyAdmin ferme", montage: func() *httptest.Server {
			return serveur(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/pma/" || r.URL.Path == "/pma/index.php" {
					repondre(w, http.StatusOK, `<form method="post">phpMyAdmin <input type="hidden" name="token" value="p1"><input name="pma_username"><input name="pma_password"></form>`)
					return
				}
				repondre(w, http.StatusNotFound, "")
			})
		}},
		{nom: "partage Nextcloud", vecteur: "nuage:/public.php/dav/files/AbCdEf123456/", deploiementOK: true, montage: func() *httptest.Server {
			stock := fichiers()
			return serveur(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/status.php":
					repondre(w, http.StatusOK, `{"installed":true,"productname":"Nextcloud","version":"28.0.1.1"}`)
				case r.URL.Path == "/":
					repondre(w, http.StatusOK, `<html><a href="/s/AbCdEf123456">partage</a></html>`)
				case r.Method == "PROPFIND":
					repondre(w, 207, `<?xml version="1.0"?><d:multistatus/>`)
				case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/public.php/dav/files/AbCdEf123456/"):
					stock[r.URL.Path] = source
					w.WriteHeader(http.StatusCreated)
				case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/public.php/dav/files/AbCdEf123456/"):
					if _, existe := stock[r.URL.Path]; !existe {
						repondre(w, http.StatusNotFound, "")
						return
					}
					delete(stock, r.URL.Path)
					w.WriteHeader(http.StatusNoContent)
				default:
					servirExecute(stock, w, r)
				}
			})
		}},
		{nom: "Adminer ferme", montage: func() *httptest.Server {
			return serveur(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/adminer.php" {
					repondre(w, http.StatusOK, `<form><input name="auth[username]"></form>`)
					return
				}
				repondre(w, http.StatusNotFound, "")
			})
		}},
	}

	ctxBase := context.Background()
	dossier, _ := os.MkdirTemp("", "banc-hydra-")
	st, err := store.Open(ctxBase, dossier)
	if err != nil {
		panic(err)
	}
	defer st.Close()
	if err := st.Migrate(ctxBase); err != nil {
		panic(err)
	}
	utilisateur, err := st.CreateUser(ctxBase, "banc@example.tld", "banc", "x", "admin")
	if err != nil {
		panic(err)
	}
	liste, err := st.CreateList(ctxBase, utilisateur.ID, "banc", "L7", []string{"127.0.0.1"}, true)
	if err != nil {
		panic(err)
	}
	chemin, err := st.CreatePath(ctxBase, utilisateur.ID, "/", []string{"/"}, "banc")
	if err != nil {
		panic(err)
	}
	crack, err := st.CreateCrack(ctxBase, utilisateur.ID, liste.ID, chemin.ID, true)
	if err != nil {
		panic(err)
	}

	echecs := 0
	fmt.Printf("%-28s %-46s %-8s %-8s %s\n", "CAS", "VECTEUR ATTENDU", "TROUVE", "DEPOT", "VERDICT")
	for _, c := range casListe {
		serveur := c.montage()
		base, _ := url.Parse(serveur.URL)
		scanner := scan.NewScanner(st, 5*time.Second, 2)
		scanner.DecouvrirVecteurs(ctx, crack, base.Host, base)
		hits, _ := st.Hits(ctx, crack.UserID, "upload", "", base.Host, 50)
		trouves := make([]string, 0, len(hits))
		for _, hit := range hits {
			trouves = append(trouves, hit.Method)
		}
		sort.Strings(trouves)
		attendu := c.vecteur
		correspond := 0
		for _, trouve := range trouves {
			if trouve == attendu || strings.HasPrefix(trouve, attendu+":") {
				correspond++
			}
		}
		bon := (attendu == "" && len(trouves) == 0) || (attendu != "" && correspond > 0)
		depot := "n/a"
		if attendu != "" {
			lien, err := deployer(ctx, attendu, base.Host)
			if err != nil {
				depot = "echec"
				if detail := os.Getenv("BANC_VERBEUX"); detail != "" {
					fmt.Printf("    erreur: %v\n", err)
				}
				bon = bon && !c.deploiementOK
			} else {
				depot = "ok"
				bon = bon && c.deploiementOK
				if !verifier(lien) {
					depot = "muet"
					bon = false
				}
				supprimer(attendu, base.Host, lien)
				if strings.HasPrefix(attendu, "put") || strings.HasPrefix(attendu, "dav") {
					if verifier(lien) {
						depot = "non supprime"
						bon = false
					}
				}
			}
		}
		verdict := "conforme"
		if !bon {
			verdict = "ECART"
			echecs++
		}
		fmt.Printf("%-28s %-46s %-8s %-8s %s\n", c.nom, tronque(attendu, 46), tronque(strings.Join(trouves, ","), 8), depot, verdict)
		serveur.Close()
	}
	fmt.Printf("\n%d cas, %d ecart(s)\n", len(casListe), echecs)
	if echecs > 0 {
		os.Exit(1)
	}
}

// servirExecute sert un fichier depose comme si PHP l'avait execute.
func servirExecute(stock map[string]string, w http.ResponseWriter, r *http.Request) {
	if _, existe := stock[r.URL.Path]; !existe {
		repondre(w, http.StatusNotFound, "")
		return
	}
	if strings.HasSuffix(r.URL.Path, ".php") || strings.HasSuffix(r.URL.Path, ".phtml") {
		repondre(w, http.StatusOK, "missing")
		return
	}
	repondre(w, http.StatusOK, stock[r.URL.Path])
}

func tronque(texte string, taille int) string {
	if len(texte) <= taille {
		return texte
	}
	return texte[:taille-1] + "…"
}

func deployer(ctx context.Context, vecteur, cible string) (string, error) {
	nom, chemin, _ := strings.Cut(vecteur, ":")
	switch nom {
	case "put":
		return mailer.DeployerPUT(ctx, cible, "/")
	case "dav":
		return mailer.DeployerPUT(ctx, cible, chemin)
	case "formulaire":
		return mailer.DeployerFormulaire(ctx, cible, chemin)
	case "elfinder", "kcfinder", "fckeditor":
		return mailer.DeployerEndpoint(ctx, cible, chemin, nom)
	case "adminer":
		return mailer.DeployerPMA(ctx, cible, chemin)
	case "pma":
		return mailer.DeployerPMApma(ctx, cible, chemin)
	case "nuage":
		return mailer.DeployerNuage(ctx, cible, chemin)
	}
	return "", fmt.Errorf("vecteur inconnu %q", nom)
}

func supprimer(vecteur, cible, lien string) {
	nom, chemin, _ := strings.Cut(vecteur, ":")
	adresse, _ := url.Parse(lien)
	switch nom {
	case "put", "dav":
		mailer.SupprimerPUT(cible, adresse.Path)
	case "elfinder", "kcfinder", "fckeditor":
		mailer.SupprimerEndpoint(cible, chemin, adresse.Path, nom)
	case "pma":
		mailer.SupprimerPMApma(context.Background(), cible, chemin, lien)
	case "nuage":
		mailer.SupprimerNuage(cible, chemin, lien)
	}
}

func verifier(lien string) bool {
	reponse, err := http.Get(lien)
	if err != nil {
		return false
	}
	defer reponse.Body.Close()
	corps, _ := io.ReadAll(io.LimitReader(reponse.Body, 64*1024))
	return reponse.StatusCode == http.StatusOK && strings.Contains(strings.ToLower(string(corps)), "missing")
}
