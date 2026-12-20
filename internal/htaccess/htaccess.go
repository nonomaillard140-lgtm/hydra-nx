// Package htaccess fournit des directives reactivant PHP dans un dossier
// d'upload ou l'execution a ete coupee.
package htaccess

import "strings"

// Variantes sont essayees dans l'ordre : FPM d'abord, mod_php ensuite.
var Variantes = [][]byte{
	[]byte(`<FilesMatch "\.ph(p[0-9]?|tml)$">
  SetHandler "proxy:unix:/run/php/php8.3-fpm.sock|fcgi://localhost"
</FilesMatch>
`),
	[]byte(`AddType application/x-httpd-php .php .phtml
<FilesMatch "\.ph(p[0-9]?|tml)$">
  SetHandler application/x-httpd-php
</FilesMatch>
`),
}

// Execute indique que le corps recu est du PHP execute et non son source.
func Execute(corps []byte) bool {
	return !strings.HasPrefix(strings.TrimSpace(string(corps)), "<?php")
}
