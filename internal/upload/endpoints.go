package upload

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Endpoint designe un gestionnaire de fichiers connu.
type Endpoint struct {
	Type    string
	Chemin  string
	Requete string
}

// Endpoints liste les connecteurs sondes, avec leur requete de reconnaissance.
var Endpoints = []Endpoint{
	{Type: "elfinder", Chemin: "/elfinder/php/connector.minimal.php", Requete: "cmd=open&target=l1_Lw"},
	{Type: "elfinder", Chemin: "/elfinder/connector.php", Requete: "cmd=open&target=l1_Lw"},
	{Type: "kcfinder", Chemin: "/kcfinder/browse.php", Requete: "type=files"},
	{Type: "elfinder", Chemin: "/richfilemanager/php/connector.php", Requete: "cmd=open&target=l1_Lw"},
	{Type: "elfinder", Chemin: "/filemanager/connector.php", Requete: "cmd=open&target=l1_Lw"},
	{Type: "elfinder", Chemin: "/fm/connector.php", Requete: "cmd=open&target=l1_Lw"},
	{Type: "kcfinder", Chemin: "/kcfinder/browse.php", Requete: "act=files"},
	{Type: "fckeditor", Chemin: "/fckeditor/editor/filemanager/connectors/php/connector.php", Requete: "Command=GetFoldersAndFiles&Type=File&CurrentFolder=/"},
	{Type: "fckeditor", Chemin: "/editor/filemanager/connectors/php/connector.php", Requete: "Command=GetFoldersAndFiles&Type=File&CurrentFolder=/"},
}

// DavChemins liste les collections WebDAV sondées.
var DavChemins = []string{"/dav/", "/webdav/", "/dav/files/", "/remote.php/webdav/"}

var signatures = map[string]*regexp.Regexp{
	"elfinder":  regexp.MustCompile(`(?i)"(cwd|uplMaxSize|api)"`),
	"kcfinder":  regexp.MustCompile(`(?i)kcfinder`),
	"fckeditor": regexp.MustCompile(`(?i)<Connector`),
}

var baliseURL = regexp.MustCompile(`(?is)<Url>\s*([^<]+?)\s*</Url>`)

// Reconnaitre confronte un corps de reponse a la signature du connecteur.
func Reconnaitre(endpoint Endpoint, corps []byte) bool {
	signature, ok := signatures[endpoint.Type]
	if !ok || len(corps) == 0 || len(corps) > 512*1024 {
		return false
	}
	return signature.Match(corps)
}

func ajouter(adresse string, paires ...string) string {
	base, err := url.Parse(adresse)
	if err != nil {
		return adresse
	}
	requete := base.Query()
	for i := 0; i+1 < len(paires); i += 2 {
		requete.Set(paires[i], paires[i+1])
	}
	base.RawQuery = requete.Encode()
	return base.String()
}

// DeposerEndpoint envoie le fichier au connecteur et renvoie son chemin public.
func DeposerEndpoint(ctx context.Context, typeVecteur, adresse, nom string, contenu []byte) (string, error) {
	base, err := url.Parse(adresse)
	if err != nil {
		return "", err
	}
	var corps bytes.Buffer
	ecrivain := multipart.NewWriter(&corps)
	champ := "upload[]"
	requete := adresse
	switch typeVecteur {
	case "elfinder":
		requete = ajouter(adresse, "cmd", "upload", "target", "l1_Lw")
	case "kcfinder":
		requete = ajouter(adresse, "act", "upload")
	case "fckeditor":
		champ = "NewFile"
		requete = ajouter(adresse, "Command", "FileUpload", "Type", "File", "CurrentFolder", "/")
	default:
		return "", fmt.Errorf("connecteur inconnu %q", typeVecteur)
	}
	partie, err := ecrivain.CreateFormFile(champ, nom)
	if err != nil {
		return "", err
	}
	if _, err := partie.Write(contenu); err != nil {
		return "", err
	}
	if err := ecrivain.Close(); err != nil {
		return "", err
	}
	client := &http.Client{Timeout: 30 * time.Second}
	demande, err := http.NewRequestWithContext(ctx, http.MethodPost, requete, &corps)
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
	if reponse.StatusCode < 200 || reponse.StatusCode > 299 {
		return "", fmt.Errorf("connecteur en HTTP %d", reponse.StatusCode)
	}
	switch typeVecteur {
	case "elfinder":
		var document struct {
			Added []struct {
				Nom string `json:"name"`
			} `json:"added"`
		}
		if json.Unmarshal(page, &document) == nil && len(document.Added) > 0 && document.Added[0].Nom != "" {
			return "/" + document.Added[0].Nom, nil
		}
	case "kcfinder":
		var document struct {
			Files []struct {
				URL string `json:"url"`
			} `json:"files"`
		}
		if json.Unmarshal(page, &document) == nil && len(document.Files) > 0 && document.Files[0].URL != "" {
			if resolu, err := base.Parse(document.Files[0].URL); err == nil {
				return resolu.Path, nil
			}
		}
	case "fckeditor":
		if trouve := baliseURL.FindSubmatch(page); len(trouve) > 1 {
			return string(trouve[1]), nil
		}
	}
	return "", fmt.Errorf("chemin du fichier introuvable")
}

func supprimerEndpoint(schema, cible, connecteur, fichier, typeVecteur string) error {
	adresse := schema + "://" + cible + connecteur
	relatif := strings.TrimPrefix(fichier, "/")
	if relatif == "" {
		return fmt.Errorf("fichier vide")
	}
	client := &http.Client{Timeout: 10 * time.Second}
	var demande *http.Request
	var err error
	switch typeVecteur {
	case "kcfinder":
		var corps bytes.Buffer
		ecrivain := multipart.NewWriter(&corps)
		_ = ecrivain.WriteField("files[]", relatif)
		_ = ecrivain.Close()
		demande, err = http.NewRequest(http.MethodPost, ajouter(adresse, "act", "delete"), &corps)
		if err != nil {
			return err
		}
		demande.Header.Set("Content-Type", ecrivain.FormDataContentType())
	case "fckeditor":
		demande, err = http.NewRequest(http.MethodGet, ajouter(adresse, "Command", "DeleteFile", "Type", "File", "CurrentFolder", "/", "FileName", relatif), nil)
		if err != nil {
			return err
		}
	default:
		hash := "l1_" + base64.RawURLEncoding.EncodeToString([]byte("/"+relatif))
		demande, err = http.NewRequest(http.MethodGet, ajouter(adresse, "cmd", "rm", "targets[]", hash), nil)
		if err != nil {
			return err
		}
	}
	reponse, err := client.Do(demande)
	if err != nil {
		return err
	}
	reponse.Body.Close()
	return nil
}

// SupprimerEndpoint retire un fichier depose, en TLS puis en clair. Le chemin
// est celui du connecteur, le nom celui du fichier a retirer.
func SupprimerEndpoint(cible, connecteur, fichier, typeVecteur string) {
	if connecteur == "" || fichier == "" || fichier == "/" {
		return
	}
	for _, schema := range []string{"https", "http"} {
		if supprimerEndpoint(schema, cible, connecteur, fichier, typeVecteur) == nil {
			return
		}
	}
}
