package ftp

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path"
	"strconv"
	"strings"
	"time"
)

// Port reste variable pour les tests.
var Port = "21"

// Debug active la trace du dialogue FTP (HYDRA_FTP_DEBUG=1).
var Debug = os.Getenv("HYDRA_FTP_DEBUG") != ""

// Dossiers candidats pour atteindre la racine web.
var Dossiers = []string{"public_html", "www", "htdocs", "httpdocs", "wwwroot", "html", "web", "public", "site", "www2"}

type client struct {
	conn    net.Conn
	lecteur *bufio.Reader
	protege bool
}

func (c *client) lire() (int, string, error) {
	ligne, err := c.lecteur.ReadString('\n')
	if err != nil {
		if Debug {
			log.Printf("ftp ! lecture: %v", err)
		}
		return 0, "", err
	}
	ligne = strings.TrimRight(ligne, "\r\n")
	if Debug {
		log.Printf("ftp < %s", ligne)
	}
	if len(ligne) < 3 {
		return 0, ligne, fmt.Errorf("réponse FTP courte")
	}
	code, err := strconv.Atoi(ligne[:3])
	if err != nil {
		return 0, ligne, fmt.Errorf("réponse FTP illisible: %s", ligne)
	}
	if len(ligne) > 3 && ligne[3] == '-' {
		prefixe := ligne[:3] + " "
		for {
			suite, err := c.lecteur.ReadString('\n')
			if err != nil {
				return code, ligne, err
			}
			if Debug {
				log.Printf("ftp < %s", strings.TrimRight(suite, "\r\n"))
			}
			if strings.HasPrefix(suite, prefixe) {
				break
			}
		}
	}
	return code, ligne, nil
}

func (c *client) attendre(codes ...int) (string, error) {
	code, ligne, err := c.lire()
	if err != nil {
		return "", err
	}
	for _, attendu := range codes {
		if code == attendu {
			return ligne, nil
		}
	}
	return "", fmt.Errorf("réponse FTP inattendue: %s", ligne)
}

func (c *client) envoyer(commande string) error {
	if Debug {
		if strings.HasPrefix(commande, "PASS ") {
			log.Printf("ftp > PASS ***")
		} else {
			log.Printf("ftp > %s", commande)
		}
	}
	_, err := io.WriteString(c.conn, commande+"\r\n")
	if err != nil && Debug {
		log.Printf("ftp ! écriture: %v", err)
	}
	return err
}

func (c *client) negocier(utilisateur, secret string, securise bool) error {
	if _, err := c.attendre(220); err != nil {
		return err
	}
	if securise {
		if err := c.envoyer("AUTH TLS"); err != nil {
			return err
		}
		if _, err := c.attendre(234, 334); err != nil {
			return err
		}
		hote, _, _ := net.SplitHostPort(c.conn.RemoteAddr().String())
		securiseConn := tls.Client(c.conn, &tls.Config{ServerName: hote, InsecureSkipVerify: true})
		if err := securiseConn.Handshake(); err != nil {
			return err
		}
		c.conn = securiseConn
		c.lecteur = bufio.NewReader(securiseConn)
		c.protege = true
		if err := c.envoyer("PBSZ 0"); err != nil {
			return err
		}
		if _, err := c.attendre(200); err != nil {
			return err
		}
		if err := c.envoyer("PROT P"); err != nil {
			return err
		}
		if _, err := c.attendre(200); err != nil {
			return err
		}
	}
	if err := c.envoyer("USER " + utilisateur); err != nil {
		return err
	}
	if _, err := c.attendre(230, 331); err != nil {
		return err
	}
	if err := c.envoyer("PASS " + secret); err != nil {
		return err
	}
	if _, err := c.attendre(230, 202); err != nil {
		return err
	}
	if err := c.envoyer("TYPE I"); err != nil {
		return err
	}
	if _, err := c.attendre(200); err != nil {
		return err
	}
	return nil
}

// aller change de dossier et renvoie le code de réponse.
func (c *client) aller(chemin string) int {
	if err := c.envoyer("CWD " + chemin); err != nil {
		return 0
	}
	code, _, err := c.lire()
	if err != nil {
		return 0
	}
	return code
}

func (c *client) passif() (net.Conn, error) {
	if err := c.envoyer("PASV"); err != nil {
		return nil, err
	}
	ligne, err := c.attendre(227)
	if err != nil {
		return nil, err
	}
	debut := strings.Index(ligne, "(")
	fin := strings.Index(ligne, ")")
	if debut < 0 || fin <= debut {
		return nil, fmt.Errorf("réponse PASV illisible: %s", ligne)
	}
	parties := strings.Split(ligne[debut+1:fin], ",")
	if len(parties) != 6 {
		return nil, fmt.Errorf("adresse PASV illisible: %s", ligne)
	}
	hote := strings.Join(parties[0:4], ".")
	portHaut, _ := strconv.Atoi(parties[4])
	portBas, _ := strconv.Atoi(parties[5])
	brut, err := net.DialTimeout("tcp", net.JoinHostPort(hote, strconv.Itoa(portHaut*256+portBas)), 10*time.Second)
	if err != nil {
		return nil, err
	}
	return brut, nil
}

// chiffrer enveloppe le canal de données quand le contrôle est chiffré.
func (c *client) chiffrer(brut net.Conn) (net.Conn, error) {
	if !c.protege {
		return brut, nil
	}
	hote, _, _ := net.SplitHostPort(brut.RemoteAddr().String())
	securise := tls.Client(brut, &tls.Config{ServerName: hote, InsecureSkipVerify: true})
	if err := securise.Handshake(); err != nil {
		brut.Close()
		return nil, err
	}
	return securise, nil
}

// liste renvoie les sous-dossiers du dossier courant.
func (c *client) liste() ([]string, error) {
	brut, err := c.passif()
	if err != nil {
		return nil, err
	}
	_ = brut.SetDeadline(time.Now().Add(30 * time.Second))
	if err := c.envoyer("MLSD"); err != nil {
		brut.Close()
		return nil, err
	}
	if _, err := c.attendre(150, 125); err != nil {
		brut.Close()
		return nil, err
	}
	donnees, err := c.chiffrer(brut)
	if err != nil {
		return nil, err
	}
	defer donnees.Close()
	var noms []string
	scanner := bufio.NewScanner(donnees)
	for scanner.Scan() {
		ligne := scanner.Text()
		i := strings.Index(ligne, " ")
		if i < 0 {
			continue
		}
		meta, nom := ligne[:i], strings.TrimSpace(ligne[i+1:])
		if nom == "" || nom == "." || nom == ".." {
			continue
		}
		if strings.Contains(strings.ToLower(meta), "type=dir") {
			noms = append(noms, nom)
		}
	}
	if _, err := c.attendre(226, 250); err != nil {
		return noms, err
	}
	return noms, nil
}

// racine localise le premier dossier web accessible, en le créant au besoin.
func (c *client) racine() string {
	for _, dossier := range Dossiers {
		c.aller("/")
		code := c.aller(dossier)
		if code == 250 {
			return dossier
		}
		if code != 550 {
			continue
		}
		if err := c.envoyer("MKD " + dossier); err != nil {
			continue
		}
		if codeMkd, _, errMkd := c.lire(); errMkd != nil || (codeMkd != 257 && codeMkd != 250) {
			continue
		}
		if c.aller(dossier) == 250 {
			return dossier
		}
	}
	c.aller("/")
	if noms, err := c.liste(); err == nil {
		for _, nom := range noms {
			if c.aller(nom) == 250 {
				return nom
			}
		}
	}
	c.aller("/")
	return ""
}

func (c *client) deposer(cheminDistant string, contenu []byte) error {
	brut, err := c.passif()
	if err != nil {
		return err
	}
	_ = brut.SetDeadline(time.Now().Add(30 * time.Second))
	if err := c.envoyer("STOR " + cheminDistant); err != nil {
		brut.Close()
		return err
	}
	if _, err := c.attendre(150, 125); err != nil {
		brut.Close()
		return err
	}
	donnees, err := c.chiffrer(brut)
	if err != nil {
		return err
	}
	if _, err := donnees.Write(contenu); err != nil {
		donnees.Close()
		return err
	}
	donnees.Close()
	if _, err := c.attendre(226, 250); err != nil {
		return err
	}
	return nil
}

// Deposer dépose un fichier dans le premier dossier web accessible et renvoie
// le chemin distant utilisé.
func Deposer(hote, utilisateur, secret string, securise bool, nom string, contenu []byte) (string, error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(hote, Port), 10*time.Second)
	if err != nil {
		return "", err
	}
	_ = conn.SetDeadline(time.Now().Add(45 * time.Second))
	c := &client{conn: conn, lecteur: bufio.NewReader(conn)}
	defer func() {
		_ = c.envoyer("QUIT")
		conn.Close()
	}()
	if err := c.negocier(utilisateur, secret, securise); err != nil {
		return "", err
	}
	dossier := c.racine()
	if dossier == "" {
		return "", fmt.Errorf("aucun dossier web accessible")
	}
	if err := c.deposer(nom, contenu); err != nil {
		return "", err
	}
	return "/" + nom, nil
}

// Verifier teste une authentification FTP sans rien deposer.
func Verifier(hote, utilisateur, secret string) error {
	var derniere error
	for _, securise := range []bool{true, false} {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(hote, Port), 10*time.Second)
		if err != nil {
			return err
		}
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
		c := &client{conn: conn, lecteur: bufio.NewReader(conn)}
		err = c.negocier(utilisateur, secret, securise)
		_ = c.envoyer("QUIT")
		conn.Close()
		if err == nil {
			return nil
		}
		derniere = err
	}
	return derniere
}

// Supprimer efface un fichier distant. Les erreurs sont silencieuses côté appelant.
func Supprimer(hote, utilisateur, secret string, securise bool, cheminDistant string) error {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(hote, Port), 10*time.Second)
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(45 * time.Second))
	c := &client{conn: conn, lecteur: bufio.NewReader(conn)}
	defer func() {
		_ = c.envoyer("QUIT")
		conn.Close()
	}()
	if err := c.negocier(utilisateur, secret, securise); err != nil {
		return err
	}
	if c.racine() == "" {
		return fmt.Errorf("aucun dossier web accessible")
	}
	if err := c.envoyer("DELE " + path.Base(cheminDistant)); err != nil {
		return err
	}
	if _, err := c.attendre(250); err != nil {
		return err
	}
	return nil
}
