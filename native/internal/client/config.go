// Package client manages local trusted-PC configuration and OS keyring lookup
// for the Linux xbox-tail CLI.
package client

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"xbox-tail-browser/native/internal/lan"
	"xbox-tail-browser/native/internal/tailscale"
)

// Config persists non-secret pairing & OAuth metadata under XDG_CONFIG_HOME
// with 0600 permissions. OAuth client secrets are NEVER stored in this file.
// The Xbox LAN device token is stored in the OS keyring whenever available.
type Config struct {
	Host           string    `json:"host,omitempty"`
	Port           string    `json:"port,omitempty"`
	CertSHA256     string    `json:"cert_sha256,omitempty"`
	DeviceID       string    `json:"device_id,omitempty"`
	DeviceName     string    `json:"device_name,omitempty"`
	TokenInKeyring bool      `json:"token_in_keyring,omitempty"`
	Token          string    `json:"token,omitempty"`
	PairedAt       time.Time `json:"paired_at,omitempty"`

	OAuthClientID string `json:"oauth_client_id,omitempty"`
	OAuthTag      string `json:"oauth_tag,omitempty"`
	OAuthTailnet  string `json:"oauth_tailnet,omitempty"`
}

// DefaultConfigPath honors XBOX_TAIL_CONFIG, then XDG_CONFIG_HOME, then ~/.config.
func DefaultConfigPath() (string, error) {
	if p := strings.TrimSpace(os.Getenv("XBOX_TAIL_CONFIG")); p != "" {
		return p, nil
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "xbox-tail", "config.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "xbox-tail", "config.json"), nil
}

// Load reads Config from path. Returns an empty Config and os.ErrNotExist if absent.
func Load(path string) (*Config, error) {
	if path == "" {
		var err error
		path, err = DefaultConfigPath()
		if err != nil {
			return nil, err
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	if cfg.Port == "" {
		cfg.Port = lan.DefaultPort
	}
	if cfg.OAuthTag == "" {
		cfg.OAuthTag = tailscale.DefaultDeviceTag
	}
	if cfg.OAuthTailnet == "" {
		cfg.OAuthTailnet = tailscale.DefaultTailnetSlug
	}
	return &cfg, nil
}

// Save writes Config atomically with 0700 directory and 0600 file permissions.
func Save(path string, cfg *Config) error {
	if path == "" {
		var err error
		path, err = DefaultConfigPath()
		if err != nil {
			return err
		}
	}
	if cfg.Port == "" {
		cfg.Port = lan.DefaultPort
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return lan.WriteFileAtomic(path, data, 0o600)
}

// TokenAccount builds the OS keyring account key for a paired Xbox LAN device token.
func TokenAccount(cfg *Config) string {
	if cfg == nil {
		return ""
	}
	return cfg.DeviceID + "@" + cfg.CertSHA256[:min(16, len(cfg.CertSHA256))]
}

// SavePairedToken stores the LAN device token in the OS keyring.
// Writing the token to the 0600 config file is forbidden unless allowPlaintext
// is explicitly requested by the user.
func SavePairedToken(ctx context.Context, store tailscale.SecretStore, cfg *Config, token string, allowPlaintext bool) (inKeyring bool, err error) {
	if store != nil && store.Available() {
		acct := TokenAccount(cfg)
		label := "Xbox Tail Browser LAN token (" + cfg.Host + ")"
		if serr := store.Store(ctx, tailscale.KeyringServiceLAN, acct, label, token); serr == nil {
			cfg.TokenInKeyring = true
			cfg.Token = ""
			return true, nil
		} else if !allowPlaintext {
			return false, serr
		}
	} else if !allowPlaintext {
		return false, tailscale.ErrKeyringUnavailable
	}
	cfg.TokenInKeyring = false
	cfg.Token = token
	return false, nil
}

// ClearLocalPairing removes pairing fields from Config and deletes any keyring token
// while preserving OAuth client metadata.
func ClearLocalPairing(ctx context.Context, path string, store tailscale.SecretStore) error {
	cfg, err := Load(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if cfg.TokenInKeyring && store != nil && store.Available() {
		_ = store.Clear(ctx, tailscale.KeyringServiceLAN, TokenAccount(cfg))
	}
	cfg.Host = ""
	cfg.CertSHA256 = ""
	cfg.DeviceID = ""
	cfg.DeviceName = ""
	cfg.TokenInKeyring = false
	cfg.Token = ""
	cfg.PairedAt = time.Time{}
	if cfg.OAuthClientID == "" {
		if path == "" {
			if p, perr := DefaultConfigPath(); perr == nil {
				path = p
			}
		}
		if path != "" {
			err := os.Remove(path)
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		return nil
	}
	return Save(path, cfg)
}

// ResolveAuth builds a pinned lan.AuthConfig from saved pairing metadata + keyring/config token.
func ResolveAuth(ctx context.Context, configPath, hostOverride, portOverride string, store tailscale.SecretStore) (lan.AuthConfig, *Config, error) {
	cfg, err := Load(configPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return lan.AuthConfig{}, nil, &lan.APIError{
				Code:    "not_paired",
				Message: "Xbox ещё не сопряжён с этим ПК",
				Hint:    "Нажмите «Настроить с ПК» на Xbox и выполните: xbox-tail pair <IPv4 Xbox>",
			}
		}
		return lan.AuthConfig{}, nil, err
	}
	host := strings.TrimSpace(hostOverride)
	if host == "" {
		host = strings.TrimSpace(cfg.Host)
	}
	port := strings.TrimSpace(portOverride)
	if port == "" {
		port = strings.TrimSpace(cfg.Port)
	}
	if port == "" {
		port = lan.DefaultPort
	}
	if host == "" || cfg.CertSHA256 == "" || cfg.DeviceID == "" {
		return lan.AuthConfig{}, cfg, &lan.APIError{
			Code:    "not_paired",
			Message: "Xbox ещё не сопряжён с этим ПК",
			Hint:    "Нажмите «Настроить с ПК» на Xbox и выполните: xbox-tail pair <IPv4 Xbox>",
		}
	}
	tok := strings.TrimSpace(cfg.Token)
	if cfg.TokenInKeyring {
		if store == nil {
			return lan.AuthConfig{}, cfg, tailscale.ErrKeyringUnavailable
		}
		lookedUp, lerr := store.Lookup(ctx, tailscale.KeyringServiceLAN, TokenAccount(cfg))
		if lerr != nil {
			return lan.AuthConfig{}, cfg, &lan.APIError{
				Code:    "not_paired",
				Message: "не удалось прочитать токен Xbox из системного хранилища: " + lerr.Error(),
				Hint:    "Разблокируйте keyring или повторите сопряжение: xbox-tail pair <IPv4 Xbox>",
			}
		}
		tok = lookedUp
	}
	if tok == "" {
		return lan.AuthConfig{}, cfg, &lan.APIError{
			Code:    "not_paired",
			Message: "отсутствует токен доверенного ПК",
			Hint:    "Нажмите «Настроить с ПК» на Xbox и выполните: xbox-tail pair <IPv4 Xbox>",
		}
	}
	return lan.AuthConfig{
		Address:    net.JoinHostPort(host, port),
		CertSHA256: cfg.CertSHA256,
		Token:      tok,
	}, cfg, nil
}
