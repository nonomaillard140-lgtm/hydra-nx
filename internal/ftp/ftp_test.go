package ftp

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"testing"
)

func serveurFTP(t *testing.T, refus bool) (string, *[]byte) {
	t.Helper()
	ecoute, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ecoute.Close() })
	var recu []byte
	traiter := func(conn net.Conn) {
		defer conn.Close()
		lecteur := bufio.NewReader(conn)
		fmt.Fprint(conn, "220 pret\r\n")
		var donnees net.Listener
		for {
			ligne, err := lecteur.ReadString('\n')
			if err != nil {
				return
			}
			commande := strings.TrimSpace(ligne)
			switch {
			case strings.HasPrefix(commande, "USER"):
				fmt.Fprint(conn, "331 mot de passe\r\n")
			case strings.HasPrefix(commande, "PASS"):
				if refus {
					fmt.Fprint(conn, "530 refuse\r\n")
					continue
				}
				fmt.Fprint(conn, "230 connecte\r\n")
			case commande == "TYPE I":
				fmt.Fprint(conn, "200 binaire\r\n")
			case strings.HasPrefix(commande, "CWD"):
				fmt.Fprint(conn, "250 dossier\r\n")
			case commande == "PASV":
				donnees, _ = net.Listen("tcp", "127.0.0.1:0")
				port := donnees.Addr().(*net.TCPAddr).Port
				fmt.Fprintf(conn, "227 passif (127,0,0,1,%d,%d)\r\n", port/256, port%256)
			case strings.HasPrefix(commande, "STOR"):
				fmt.Fprint(conn, "150 envoi\r\n")
				flux, _ := donnees.Accept()
				recu, _ = bufio.NewReader(flux).ReadBytes(0)
				flux.Close()
				donnees.Close()
				fmt.Fprint(conn, "226 recu\r\n")
			case strings.HasPrefix(commande, "DELE"):
				fmt.Fprint(conn, "250 supprime\r\n")
			case commande == "QUIT":
				fmt.Fprint(conn, "221 au revoir\r\n")
				return
			default:
				fmt.Fprint(conn, "500 inconnu\r\n")
			}
		}
	}
	go func() {
		for {
			conn, err := ecoute.Accept()
			if err != nil {
				return
			}
			go traiter(conn)
		}
	}()
	_, port, _ := net.SplitHostPort(ecoute.Addr().String())
	return port, &recu
}

func serveurFactice(t *testing.T) (string, *[]byte) {
	t.Helper()
	return serveurFTP(t, false)
}

func TestVerifier(t *testing.T) {
	port, _ := serveurFactice(t)
	ancien := Port
	Port = port
	defer func() { Port = ancien }()
	if err := Verifier("127.0.0.1", "utilisateur", "secret"); err != nil {
		t.Fatal(err)
	}
}

func TestVerifierRefus(t *testing.T) {
	port, _ := serveurFTP(t, true)
	ancien := Port
	Port = port
	defer func() { Port = ancien }()
	if err := Verifier("127.0.0.1", "utilisateur", "secret"); err == nil {
		t.Fatal("authentification refusee acceptee")
	}
}

func TestDeposer(t *testing.T) {
	port, recu := serveurFactice(t)
	ancien := Port
	Port = port
	defer func() { Port = ancien }()
	chemin, err := Deposer("127.0.0.1", "utilisateur", "secret", false, "leafmailer.php", []byte("<?php echo 'SENT';"))
	if err != nil {
		t.Fatal(err)
	}
	if chemin != "/leafmailer.php" {
		t.Fatalf("chemin inattendu: %s", chemin)
	}
	if !strings.Contains(string(*recu), "SENT") {
		t.Fatalf("contenu non transmis: %q", string(*recu))
	}
}

func TestSupprimer(t *testing.T) {
	port, _ := serveurFactice(t)
	ancien := Port
	Port = port
	defer func() { Port = ancien }()
	if err := Supprimer("127.0.0.1", "utilisateur", "secret", false, "/public_html/leafmailer.php"); err != nil {
		t.Fatal(err)
	}
}
