package aicheck

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"hydra/internal/addons"
)

// Endpoints restent variables pour permettre les tests hors ligne.
var OpenAIEndpoint = "https://api.openai.com"
var AnthropicEndpoint = "https://api.anthropic.com"
var GeminiEndpoint = "https://generativelanguage.googleapis.com"
var XAIEndpoint = "https://api.x.ai"
var MistralEndpoint = "https://api.mistral.ai"
var GroqEndpoint = "https://api.groq.com"
var OpenRouterEndpoint = "https://openrouter.ai/api"
var HuggingFaceEndpoint = "https://huggingface.co/api"
var ReplicateEndpoint = "https://api.replicate.com"
var CohereEndpoint = "https://api.cohere.com"
var TogetherEndpoint = "https://api.together.xyz"
var FireworksEndpoint = "https://api.fireworks.ai"
var ElevenLabsEndpoint = "https://api.elevenlabs.io"

var client = &http.Client{Timeout: 8 * time.Second}

type apiError struct {
	Error struct {
		Message string `json:"message"`
	} `json:"error"`
	Detail struct {
		Message string `json:"message"`
	} `json:"detail"`
	Message string `json:"message"`
}

type model struct {
	ID string `json:"id"`
}

type modelList struct {
	Data []model `json:"data"`
}

func get(ctx context.Context, endpoint, path, key string, headers map[string]string) ([]byte, int, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+path, nil)
	if err != nil {
		return nil, 0, err
	}
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return nil, 0, err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 64*1024))
	return raw, response.StatusCode, err
}

func validate(ctx context.Context, provider, endpoint, path, key, prefix string, headers map[string]string, action string) (addons.Result, error) {
	key = strings.TrimSpace(key)
	if !strings.HasPrefix(key, prefix) || len(key) < 20 {
		return addons.Result{}, fmt.Errorf("clé %s non exploitable", provider)
	}
	result := addons.Result{Action: action, CheckedAt: time.Now().UTC()}
	raw, status, err := get(ctx, endpoint, path, key, headers)
	if err != nil {
		return addons.Result{}, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusBadRequest:
		var api apiError
		_ = json.Unmarshal(raw, &api)
		result.Status = addons.StatusRejected
		motif := premierMotif(api)
		if motif == "" {
			motif = fmt.Sprintf("clé refusée (HTTP %d sans détail)", status)
		}
		result.Reason = provider + " refuse la clé: " + motif
		return result, nil
	default:
		result.Status = addons.StatusReview
		result.Reason = fmt.Sprintf("réponse %s inattendue HTTP %d", provider, status)
		return result, nil
	}
	var payload modelList
	if err := json.Unmarshal(raw, &payload); err != nil {
		return addons.Result{}, err
	}
	result.Status = addons.StatusValid
	result.Reason = "clé active confirmée par " + provider
	if len(payload.Data) > 0 {
		result.Scope = fmt.Sprintf("%d modèle(s), premier: %s", len(payload.Data), payload.Data[0].ID)
	}
	return result, nil
}

// premierMotif renvoie le premier message d'erreur exploitable du fournisseur.
func premierMotif(api apiError) string {
	for _, candidat := range []string{api.Error.Message, api.Detail.Message, api.Message} {
		if motif := strings.TrimSpace(candidat); motif != "" {
			return motif
		}
	}
	return ""
}

// ValidateOpenAI liste les modèles accessibles. Seule la clé sort, vers OpenAI.
func ValidateOpenAI(ctx context.Context, key string) (addons.Result, error) {
	return validate(ctx, "OpenAI", OpenAIEndpoint, "/v1/models", key, "sk-",
		map[string]string{"Authorization": "Bearer " + strings.TrimSpace(key)},
		"Révoquer la clé, vérifier la consommation et les clés dérivées")
}

// ValidateAnthropic liste les modèles accessibles. Seule la clé sort, vers Anthropic.
func ValidateAnthropic(ctx context.Context, key string) (addons.Result, error) {
	return validate(ctx, "Anthropic", AnthropicEndpoint, "/v1/models", key, "sk-ant-",
		map[string]string{"x-api-key": strings.TrimSpace(key), "anthropic-version": "2023-06-01"},
		"Révoquer la clé, vérifier la consommation et les espaces de travail")
}

// ValidateGemini interroge la liste des modèles, la clé passant en paramètre.
func ValidateGemini(ctx context.Context, key string) (addons.Result, error) {
	propre := strings.TrimSpace(key)
	return validate(ctx, "Gemini", GeminiEndpoint, "/v1beta/models?key="+url.QueryEscape(propre), propre, "AIza", nil,
		"Révoquer la clé, vérifier la facturation et les quotas du projet")
}

// ValidateXAI liste les modèles accessibles.
func ValidateXAI(ctx context.Context, key string) (addons.Result, error) {
	return validate(ctx, "xAI", XAIEndpoint, "/v1/models", key, "xai-",
		map[string]string{"Authorization": "Bearer " + strings.TrimSpace(key)},
		"Révoquer la clé, vérifier la consommation")
}

// ValidateMistral liste les modèles accessibles.
func ValidateMistral(ctx context.Context, key string) (addons.Result, error) {
	return validate(ctx, "Mistral", MistralEndpoint, "/v1/models", key, "",
		map[string]string{"Authorization": "Bearer " + strings.TrimSpace(key)},
		"Révoquer la clé, vérifier la consommation")
}

// ValidateGroq liste les modèles accessibles.
func ValidateGroq(ctx context.Context, key string) (addons.Result, error) {
	return validate(ctx, "Groq", GroqEndpoint, "/openai/v1/models", key, "gsk_",
		map[string]string{"Authorization": "Bearer " + strings.TrimSpace(key)},
		"Révoquer la clé, vérifier la consommation")
}

// ValidateOpenRouter interroge la clé elle-même, la liste des modèles étant publique.
func ValidateOpenRouter(ctx context.Context, key string) (addons.Result, error) {
	return validate(ctx, "OpenRouter", OpenRouterEndpoint, "/v1/key", key, "sk-or-",
		map[string]string{"Authorization": "Bearer " + strings.TrimSpace(key)},
		"Révoquer la clé, vérifier le crédit et les clés filles")
}

// ValidateHuggingFace interroge le compte associé au jeton.
func ValidateHuggingFace(ctx context.Context, key string) (addons.Result, error) {
	return validate(ctx, "HuggingFace", HuggingFaceEndpoint, "/whoami-v2", key, "hf_",
		map[string]string{"Authorization": "Bearer " + strings.TrimSpace(key)},
		"Révoquer le jeton, vérifier les dépôts et les espaces")
}

// ValidateReplicate interroge le compte associé au jeton.
func ValidateReplicate(ctx context.Context, key string) (addons.Result, error) {
	return validate(ctx, "Replicate", ReplicateEndpoint, "/v1/account", key, "r8_",
		map[string]string{"Authorization": "Bearer " + strings.TrimSpace(key)},
		"Révoquer le jeton, vérifier la facturation et les modèles privés")
}

// ValidateCohere liste les modèles accessibles.
func ValidateCohere(ctx context.Context, key string) (addons.Result, error) {
	return validate(ctx, "Cohere", CohereEndpoint, "/v1/models", key, "",
		map[string]string{"Authorization": "Bearer " + strings.TrimSpace(key)},
		"Révoquer la clé, vérifier la consommation et les clés de production")
}

// ValidateTogether liste les modèles accessibles.
func ValidateTogether(ctx context.Context, key string) (addons.Result, error) {
	return validate(ctx, "Together", TogetherEndpoint, "/v1/models", key, "",
		map[string]string{"Authorization": "Bearer " + strings.TrimSpace(key)},
		"Révoquer la clé, vérifier le crédit restant")
}

// ValidateFireworks liste les modèles accessibles.
func ValidateFireworks(ctx context.Context, key string) (addons.Result, error) {
	return validate(ctx, "Fireworks", FireworksEndpoint, "/inference/v1/models", key, "",
		map[string]string{"Authorization": "Bearer " + strings.TrimSpace(key)},
		"Révoquer la clé, vérifier la facturation")
}

// ValidateElevenLabs interroge le compte, la clé passant dans un en-tête dédié.
func ValidateElevenLabs(ctx context.Context, key string) (addons.Result, error) {
	return validate(ctx, "ElevenLabs", ElevenLabsEndpoint, "/v1/user", key, "",
		map[string]string{"xi-api-key": strings.TrimSpace(key)},
		"Révoquer la clé, vérifier les quotas de caractères")
}
