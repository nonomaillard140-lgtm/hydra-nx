package cpanel

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Schema et Port restent variables pour les tests.
var Schema = "https"
var Port = "2083"

// Deposer envoie un fichier par l'API de gestion de fichiers cPanel.
func Deposer(hote, utilisateur, secret, dossier, nom string, contenu []byte) (string, error) {
	var corps bytes.Buffer
	ecrivain := multipart.NewWriter(&corps)
	partie, err := ecrivain.CreateFormFile("file-1", nom)
	if err != nil {
		return "", err
	}
	if _, err := partie.Write(contenu); err != nil {
		return "", err
	}
	_ = ecrivain.WriteField("dir", dossier)
	_ = ecrivain.WriteField("overwrite", "1")
	if err := ecrivain.Close(); err != nil {
		return "", err
	}
	cible := fmt.Sprintf("%s://%s:%s/execute/Fileman/upload_files", Schema, hote, Port)
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	demande, err := http.NewRequest(http.MethodPost, cible, &corps)
	if err != nil {
		return "", err
	}
	demande.Header.Set("Content-Type", ecrivain.FormDataContentType())
	demande.SetBasicAuth(utilisateur, secret)
	reponse, err := client.Do(demande)
	if err != nil {
		return "", err
	}
	defer reponse.Body.Close()
	texte, _ := io.ReadAll(io.LimitReader(reponse.Body, 8192))
	var resultat struct {
		Status int      `json:"status"`
		Errors []string `json:"errors"`
	}
	_ = json.Unmarshal(texte, &resultat)
	if resultat.Status != 1 {
		motif := strings.Join(resultat.Errors, "; ")
		if motif == "" {
			motif = strings.TrimSpace(string(texte))
		}
		if len(motif) > 160 {
			motif = motif[:160]
		}
		return "", fmt.Errorf("cPanel refuse (HTTP %d): %s", reponse.StatusCode, motif)
	}
	return dossier + "/" + nom, nil
}

// Verifier teste l'authentification cPanel sans rien deposer.
func Verifier(ctx context.Context, hote, utilisateur, secret string) error {
	cible := fmt.Sprintf("%s://%s:%s/execute/StatsBar/get_stats", Schema, hote, Port)
	client := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	demande, err := http.NewRequestWithContext(ctx, http.MethodGet, cible, nil)
	if err != nil {
		return err
	}
	demande.SetBasicAuth(utilisateur, secret)
	reponse, err := client.Do(demande)
	if err != nil {
		return err
	}
	defer reponse.Body.Close()
	texte, _ := io.ReadAll(io.LimitReader(reponse.Body, 8192))
	if reponse.StatusCode == http.StatusUnauthorized || reponse.StatusCode == http.StatusForbidden {
		return fmt.Errorf("cPanel refuse (HTTP %d)", reponse.StatusCode)
	}
	var resultat struct {
		Status int `json:"status"`
	}
	if json.Unmarshal(texte, &resultat) == nil && resultat.Status == 1 {
		return nil
	}
	return fmt.Errorf("cPanel sans reponse exploitable (HTTP %d)", reponse.StatusCode)
}

// Supprimer efface un fichier par l'API cPanel.
func Supprimer(hote, utilisateur, secret, chemin string) error {
	corps := strings.NewReader("files=" + url.QueryEscape(chemin))
	cible := fmt.Sprintf("%s://%s:%s/execute/Fileman/delete_files", Schema, hote, Port)
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	demande, err := http.NewRequest(http.MethodPost, cible, corps)
	if err != nil {
		return err
	}
	demande.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	demande.SetBasicAuth(utilisateur, secret)
	reponse, err := client.Do(demande)
	if err != nil {
		return err
	}
	defer reponse.Body.Close()
	texte, _ := io.ReadAll(io.LimitReader(reponse.Body, 8192))
	var resultat struct {
		Status int `json:"status"`
	}
	_ = json.Unmarshal(texte, &resultat)
	if resultat.Status != 1 {
		return fmt.Errorf("cPanel refuse la suppression")
	}
	return nil
}
