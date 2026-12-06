package sftp

import (
	"fmt"
	"net"
	"path"
	"strings"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// Port reste variable pour les tests.
var Port = "22"

// Dossiers candidats, relatifs au home du compte.
var Dossiers = []string{"public_html", "www", "htdocs", "httpdocs", "wwwroot", "html", "web", "public", "site", "www2"}

func connexion(hote, utilisateur, secret string) (*ssh.Client, *sftp.Client, error) {
	configuration := &ssh.ClientConfig{
		User:            utilisateur,
		Auth:            []ssh.AuthMethod{ssh.Password(secret)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         15 * time.Second,
	}
	client, err := ssh.Dial("tcp", net.JoinHostPort(hote, Port), configuration)
	if err != nil {
		return nil, nil, err
	}
	fichiers, err := sftp.NewClient(client)
	if err != nil {
		client.Close()
		return nil, nil, err
	}
	return client, fichiers, nil
}

// inscriptible vérifie qu'un dossier existe et accepte un fichier.
func inscriptible(fichiers *sftp.Client, dossier string) bool {
	info, err := fichiers.Stat(dossier)
	if err != nil || !info.IsDir() {
		return false
	}
	essai := path.Join(dossier, fmt.Sprintf(".h%d", time.Now().UnixNano()))
	fichier, err := fichiers.Create(essai)
	if err != nil {
		return false
	}
	fichier.Close()
	_ = fichiers.Remove(essai)
	return true
}

// racine localise le premier dossier web inscriptible.
func racine(fichiers *sftp.Client) string {
	home, err := fichiers.Getwd()
	if err != nil || home == "" {
		return ""
	}
	for _, dossier := range Dossiers {
		complet := path.Join(home, dossier)
		if inscriptible(fichiers, complet) {
			return complet
		}
	}
	if inscriptible(fichiers, home) {
		return home
	}
	return ""
}

// Deposer écrit le fichier dans le dossier web et renvoie son chemin d'URL.
func Deposer(hote, utilisateur, secret, nom string, contenu []byte) (string, error) {
	client, fichiers, err := connexion(hote, utilisateur, secret)
	if err != nil {
		return "", err
	}
	defer client.Close()
	defer fichiers.Close()
	dossier := racine(fichiers)
	if dossier == "" {
		return "", fmt.Errorf("aucun dossier web inscriptible")
	}
	fichier, err := fichiers.Create(path.Join(dossier, nom))
	if err != nil {
		return "", err
	}
	if _, err := fichier.Write(contenu); err != nil {
		fichier.Close()
		return "", err
	}
	if err := fichier.Close(); err != nil {
		return "", err
	}
	return "/" + nom, nil
}

// Supprimer efface un fichier déposé, retrouvé depuis son chemin d'URL.
func Supprimer(hote, utilisateur, secret, chemin string) error {
	client, fichiers, err := connexion(hote, utilisateur, secret)
	if err != nil {
		return err
	}
	defer client.Close()
	defer fichiers.Close()
	dossier := racine(fichiers)
	if dossier == "" {
		return fmt.Errorf("aucun dossier web inscriptible")
	}
	return fichiers.Remove(path.Join(dossier, strings.TrimPrefix(chemin, "/")))
}
