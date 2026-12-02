package ftp

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// Port reste variable pour les tests.
var Port = "21"

// Dossiers candidats pour atteindre la racine web.
var Dossiers = []string{"public_html", "www", "htdocs", "httpdocs", "wwwroot", ""}

type client struct {
	conn    net.Conn
	lecteur *bufio.Reader
}

func (c *client) lire() (int, string, error) {
	ligne, err := c.lecteur.ReadString('\n')
	if err != nil {
		return 0, "", err
	}
	ligne = strings.TrimRight(ligne, "\r\n")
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
	_, err := io.WriteString(c.conn, commande+"\r\n")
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

func (c *client) dossier(chemin string) bool {
	if err := c.envoyer("CWD " + chemin); err != nil {
		return false
	}
	_, err := c.attendre(250)
	return err == nil
}

func (c *client) deposer(nom string, contenu []byte) error {
	if err := c.envoyer("PASV"); err != nil {
		return err
	}
	ligne, err := c.attendre(227)
	if err != nil {
		return err
	}
	debut := strings.Index(ligne, "(")
	fin := strings.Index(ligne, ")")
	if debut < 0 || fin <= debut {
		return fmt.Errorf("réponse PASV illisible: %s", ligne)
	}
	parties := strings.Split(ligne[debut+1:fin], ",")
	if len(parties) != 6 {
		return fmt.Errorf("adresse PASV illisible: %s", ligne)
	}
	hote := strings.Join(parties[0:4], ".")
	portHaut, _ := strconv.Atoi(parties[4])
	portBas, _ := strconv.Atoi(parties[5])
	donnees, err := net.DialTimeout("tcp", net.JoinHostPort(hote, strconv.Itoa(portHaut*256+portBas)), 10*time.Second)
	if err != nil {
		return err
	}
	defer donnees.Close()
	if err := c.envoyer("STOR " + nom); err != nil {
		return err
	}
	if _, err := c.attendre(150, 125); err != nil {
		return err
	}
	if _, err := donnees.Write(contenu); err != nil {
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
	c := &client{conn: conn, lecteur: bufio.NewReader(conn)}
	defer func() {
		_ = c.envoyer("QUIT")
		conn.Close()
	}()
	if err := c.negocier(utilisateur, secret, securise); err != nil {
		return "", err
	}
	for _, dossier := range Dossiers {
		if dossier != "" && !c.dossier(dossier) {
			continue
		}
		if dossier == "" && !c.dossier("/") {
			continue
		}
		if err := c.deposer(nom, contenu); err != nil {
			continue
		}
		switch dossier {
		case "public_html", "www", "htdocs", "httpdocs", "wwwroot", "", "/":
			return "/" + nom, nil
		}
		return "/" + dossier + "/" + nom, nil
	}
	return "", fmt.Errorf("aucun dossier accessible en écriture")
}
