package score

import "strings"

type Result struct {
	Points   int
	Priority int
}

// Score mesure la gravité et la priorité de remédiation, jamais une valeur monétaire.
func Score(vuln, service string, findings int) Result {
	points := 10
	switch strings.TrimPrefix(strings.ToLower(vuln), "ggb-") {
	case "r2s-cve-2025-55182", "rce_confirmed":
		points = 95
	case "env_exposure", "wp_config_exposure", "git_exposed":
		points = 80
	case "sourcemap_exposure", "backup_exposure":
		points = 45
	case "debug_exposure", "metadata_exposure":
		points = 25
	case "uafr-file-read":
		points = 70
	case "upload-endpoint":
		points = 60
	case "mailer-php":
		points = 50
	case "nvca-config-access":
		points = 30
	case "nvca-secret":
		points = 65
	case "ajs-angularjs":
		points = 35
	}
	if findings > 0 {
		points += min(findings*3, 30)
	}
	priority := points
	if service != "generic" && service != "unknown" {
		priority += 10
	}
	return Result{Points: points, Priority: min(priority, 100)}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
