package ajs

import "regexp"

var (
	ngApp        = regexp.MustCompile(`(?i)\bng-app\b`)
	ngController = regexp.MustCompile(`(?i)\bng-controller\b`)
	module       = regexp.MustCompile(`(?i)angular\.module\(`)
	version      = regexp.MustCompile(`(?i)angular(?:js)?[\s/@-]*v?(\d+\.\d+\.\d+)`)
	inline       = regexp.MustCompile(`(?is)<script(?:\s[^>]*)?>(.*?)</script>`)
)

// Present reconnaît une application AngularJS côté client.
func Present(page []byte) bool {
	return ngApp.Match(page) || ngController.Match(page) || module.Match(page)
}

// Version extrait une version d'AngularJS si la page en cite une.
func Version(page []byte) string {
	if match := version.FindSubmatch(page); match != nil {
		return string(match[1])
	}
	return ""
}

// Inline retourne les blocs script sans source, plafonnés.
func Inline(page []byte) [][]byte {
	out := make([][]byte, 0, 5)
	for _, match := range inline.FindAllSubmatch(page, 40) {
		body := match[1]
		if len(body) < 40 || len(body) > 128*1024 {
			continue
		}
		out = append(out, body)
		if len(out) >= 5 {
			break
		}
	}
	return out
}
