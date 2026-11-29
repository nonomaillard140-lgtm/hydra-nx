package awscheck

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"hydra/internal/addons"
)

// Endpoint reste variable pour permettre les tests hors ligne.
var Endpoint = "https://sts.amazonaws.com/"

const region = "us-east-1"
const service = "sts"

var client = &http.Client{Timeout: 8 * time.Second}

type identity struct {
	Account string `xml:"GetCallerIdentityResult>Account"`
	Arn     string `xml:"GetCallerIdentityResult>Arn"`
	UserID  string `xml:"GetCallerIdentityResult>UserId"`
}

type apiError struct {
	Code    string `xml:"Error>Code"`
	Message string `xml:"Error>Message"`
}

func signature(secretKey, date, toSign string) string {
	mac := func(key []byte, data string) []byte {
		hash := hmac.New(sha256.New, key)
		hash.Write([]byte(data))
		return hash.Sum(nil)
	}
	key := mac([]byte("AWS4"+secretKey), date)
	key = mac(key, region)
	key = mac(key, service)
	key = mac(key, "aws4_request")
	return hex.EncodeToString(mac(key, toSign))
}

// Validate interroge sts:GetCallerIdentity avec la paire trouvée.
// Seuls l'identifiant et le secret sortent, vers AWS uniquement.
func Validate(ctx context.Context, accessKey, secretKey string) (addons.Result, error) {
	if !strings.HasPrefix(accessKey, "AKIA") && !strings.HasPrefix(accessKey, "ASIA") {
		return addons.Result{}, fmt.Errorf("identifiant AWS inattendu")
	}
	if len(secretKey) < 30 {
		return addons.Result{}, fmt.Errorf("secret AWS trop court")
	}
	parsed, err := url.Parse(Endpoint)
	if err != nil {
		return addons.Result{}, err
	}
	payload := "Action=GetCallerIdentity&Version=2011-06-15"
	payloadSum := sha256.Sum256([]byte(payload))
	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	date := now.Format("20060102")
	canonical := strings.Join([]string{
		http.MethodPost,
		"/",
		"",
		"content-type:application/x-www-form-urlencoded; charset=utf-8",
		"host:" + parsed.Host,
		"x-amz-date:" + amzDate,
		"",
		"content-type;host;x-amz-date",
		hex.EncodeToString(payloadSum[:]),
	}, "\n")
	canonicalSum := sha256.Sum256([]byte(canonical))
	scope := date + "/" + region + "/" + service + "/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(canonicalSum[:])
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, Endpoint, strings.NewReader(payload))
	if err != nil {
		return addons.Result{}, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	request.Header.Set("X-Amz-Date", amzDate)
	request.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+accessKey+"/"+scope+", SignedHeaders=content-type;host;x-amz-date, Signature="+signature(secretKey, date, toSign))
	response, err := client.Do(request)
	if err != nil {
		return addons.Result{}, err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 64*1024))
	if err != nil {
		return addons.Result{}, err
	}
	result := addons.Result{Action: "Révoquer la clé, vérifier CloudTrail et les ressources créées", CheckedAt: time.Now().UTC()}
	switch {
	case response.StatusCode == http.StatusOK:
		var who identity
		if err := xml.Unmarshal(raw, &who); err != nil {
			return addons.Result{}, err
		}
		result.Status = addons.StatusValid
		result.Scope = who.Arn
		result.Quota = "compte " + who.Account
		result.Reason = "clé active confirmée par AWS STS"
		return result, nil
	case response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusBadRequest:
		var api apiError
		_ = xml.Unmarshal(raw, &api)
		result.Status = addons.StatusRejected
		result.Reason = "AWS refuse la clé: " + strings.TrimSpace(api.Code+" "+api.Message)
		return result, nil
	default:
		result.Status = addons.StatusReview
		result.Reason = fmt.Sprintf("réponse AWS inattendue HTTP %d", response.StatusCode)
		return result, nil
	}
}
