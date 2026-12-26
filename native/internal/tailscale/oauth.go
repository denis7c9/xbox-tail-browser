package tailscale

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"xbox-tail-browser/native/internal/lan"
)

const (
	DefaultAPIBaseURL  = "https://api.tailscale.com"
	DefaultDeviceTag   = "tag:xbox-browser"
	DefaultKeyExpiry   = 300 // 5 minutes
	DefaultTailnetSlug = "-"
)

// OAuthClient mints single-use, non-ephemeral, tagged Tailscale auth keys locally
// on the PC using a minimal `auth_keys` scope OAuth client without bypassing
// device approval (preauthorized is always false).
type OAuthClient struct {
	BaseURL    string
	HTTPClient *http.Client
}

// ValidateTag ensures a dedicated Tailscale ACL tag (`tag:...`) is supplied.
func ValidateTag(tag string) (string, error) {
	tag = strings.TrimSpace(tag)
	if !strings.HasPrefix(tag, "tag:") || len(tag) <= len("tag:") {
		return "", errors.New("нужен выделенный тег Tailscale в формате tag:<имя> (например, tag:xbox-browser)")
	}
	for _, r := range tag[len("tag:"):] {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			return "", errors.New("тег Tailscale содержит недопустимые символы")
		}
	}
	return tag, nil
}

type oauthTokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
}

type createKeyRequest struct {
	Capabilities  createKeyCapabilities `json:"capabilities"`
	ExpirySeconds int                   `json:"expirySeconds"`
	Description   string                `json:"description"`
}

type createKeyCapabilities struct {
	Devices createKeyDevices `json:"devices"`
}

type createKeyDevices struct {
	Create createKeyDeviceCreate `json:"create"`
}

type createKeyDeviceCreate struct {
	Reusable      bool     `json:"reusable"`
	Ephemeral     bool     `json:"ephemeral"`
	Preauthorized bool     `json:"preauthorized"`
	Tags          []string `json:"tags"`
}

type createKeyResponse struct {
	ID  string `json:"id"`
	Key string `json:"key"`
}

func (c *OAuthClient) httpClient() *http.Client {
	if c != nil && c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{
		Timeout:       20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (c *OAuthClient) baseURL() string {
	if c != nil && strings.TrimSpace(c.BaseURL) != "" {
		return strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
	}
	return DefaultAPIBaseURL
}

// MintOneTimeAuthKey exchanges OAuth client credentials for a short-lived token
// and creates a single-use, non-ephemeral, non-preauthorized auth key scoped to
// the dedicated tag. Returned errors are always redacted of all secrets.
func (c *OAuthClient) MintOneTimeAuthKey(ctx context.Context, clientID, clientSecret, tailnet, tag string) (keyID, authKey string, err error) {
	clientID = strings.TrimSpace(clientID)
	clientSecret = strings.TrimSpace(clientSecret)
	if clientID == "" || clientSecret == "" {
		return "", "", errors.New("не настроены учётные данные Tailscale OAuth (client_id и client_secret в keyring)")
	}
	validTag, err := ValidateTag(tag)
	if err != nil {
		return "", "", err
	}
	tailnet = strings.TrimSpace(tailnet)
	if tailnet == "" {
		tailnet = DefaultTailnetSlug
	}

	accessToken, err := c.fetchAccessToken(ctx, clientID, clientSecret)
	if err != nil {
		return "", "", err
	}

	reqBody := createKeyRequest{
		Capabilities: createKeyCapabilities{
			Devices: createKeyDevices{
				Create: createKeyDeviceCreate{
					Reusable:      false,
					Ephemeral:     false,
					Preauthorized: false,
					Tags:          []string{validTag},
				},
			},
		},
		ExpirySeconds: DefaultKeyExpiry,
		Description:   "xbox-tail-browser one-time registration",
	}
	rawBody, err := json.Marshal(reqBody)
	if err != nil {
		return "", "", err
	}

	endpoint := c.baseURL() + "/api/v2/tailnet/" + url.PathEscape(tailnet) + "/keys"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawBody))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return "", "", fmt.Errorf("не удалось обратиться к Tailscale API для выпуска auth key: %s", lan.RedactSecrets(err.Error(), clientSecret, accessToken))
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16384))
	if err != nil {
		return "", "", fmt.Errorf("ошибка чтения ответа Tailscale API: %s", lan.RedactSecrets(err.Error(), clientSecret, accessToken))
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		msg := lan.RedactSecrets(strings.TrimSpace(string(data)), clientSecret, accessToken)
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return "", "", fmt.Errorf("Tailscale OAuth отклонил выпуск auth key (HTTP %d): проверьте scope auth_keys и право на тег %s", resp.StatusCode, validTag)
		}
		return "", "", fmt.Errorf("Tailscale API вернул HTTP %d при выпуске auth key: %s", resp.StatusCode, msg)
	}
	var out createKeyResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return "", "", errors.New("некорректный JSON при выпуске auth key в Tailscale API")
	}
	if strings.TrimSpace(out.Key) == "" {
		return "", "", errors.New("Tailscale API не вернул auth key")
	}
	return out.ID, out.Key, nil
}

func (c *OAuthClient) fetchAccessToken(ctx context.Context, clientID, clientSecret string) (string, error) {
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)

	endpoint := c.baseURL() + "/api/v2/oauth/token"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return "", fmt.Errorf("не удалось получить OAuth-токен Tailscale: %s", lan.RedactSecrets(err.Error(), clientSecret))
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16384))
	if err != nil {
		return "", fmt.Errorf("ошибка чтения ответа OAuth Tailscale: %s", lan.RedactSecrets(err.Error(), clientSecret))
	}
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return "", fmt.Errorf("ошибка авторизации Tailscale OAuth (HTTP %d): проверьте client_id и client_secret в системном хранилище", resp.StatusCode)
		}
		return "", fmt.Errorf("Tailscale OAuth вернул HTTP %d: %s", resp.StatusCode, lan.RedactSecrets(strings.TrimSpace(string(data)), clientSecret))
	}
	var out oauthTokenResponse
	if err := json.Unmarshal(data, &out); err != nil || strings.TrimSpace(out.AccessToken) == "" {
		return "", errors.New("некорректный ответ Tailscale OAuth")
	}
	return out.AccessToken, nil
}
