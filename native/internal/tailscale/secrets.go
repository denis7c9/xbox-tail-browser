package tailscale

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"xbox-tail-browser/native/internal/lan"
)

const (
	KeyringServiceOAuth = "xbox-tail-oauth"
	KeyringServiceLAN   = "xbox-tail-lan"
)

var (
	// ErrKeyringUnavailable indicates Linux Secret Service CLI (secret-tool) is missing
	// or unreachable. OAuth client secrets are NEVER written to plaintext files.
	ErrKeyringUnavailable = errors.New("системное хранилище секретов Linux недоступно (нужен secret-tool из libsecret-tools и активный keyring); секрет в открытом виде не сохраняется")

	// ErrSecretNotFound indicates no secret is stored under the requested attributes.
	ErrSecretNotFound = errors.New("секрет не найден в системном хранилище")
)

// SecretStore abstracts OS keyring access so CLI tests run without a desktop keyring.
type SecretStore interface {
	Available() bool
	Store(ctx context.Context, service, account, label, secret string) error
	Lookup(ctx context.Context, service, account string) (string, error)
	Clear(ctx context.Context, service, account string) error
}

// SecretToolStore integrates with GNOME Keyring / KDE Secret Service via `secret-tool`.
// Secrets are passed strictly on stdin, NEVER via CLI arguments.
type SecretToolStore struct {
	Binary string
}

// DefaultSecretStore returns the standard Linux secret-tool backed store.
func DefaultSecretStore() *SecretToolStore {
	return &SecretToolStore{Binary: "secret-tool"}
}

func (s *SecretToolStore) bin() string {
	if s != nil && s.Binary != "" {
		return s.Binary
	}
	return "secret-tool"
}

// Available reports whether secret-tool is installed in PATH.
func (s *SecretToolStore) Available() bool {
	_, err := exec.LookPath(s.bin())
	return err == nil
}

func secretAttrs(service, account string) []string {
	return []string{
		"service", service,
		"account", account,
	}
}

// Store saves secret into the OS keyring via stdin (never argv).
func (s *SecretToolStore) Store(ctx context.Context, service, account, label, secret string) error {
	if !s.Available() {
		return ErrKeyringUnavailable
	}
	args := append([]string{"store", "--label", label}, secretAttrs(service, account)...)
	cmd := exec.CommandContext(ctx, s.bin(), args...)
	cmd.Stdin = strings.NewReader(secret)
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		msg := lan.RedactSecrets(strings.TrimSpace(errBuf.String()), secret)
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("не удалось сохранить секрет в keyring (secret-tool): %s", msg)
	}
	return nil
}

// Lookup retrieves a secret from the OS keyring.
func (s *SecretToolStore) Lookup(ctx context.Context, service, account string) (string, error) {
	if !s.Available() {
		return "", ErrKeyringUnavailable
	}
	args := append([]string{"lookup"}, secretAttrs(service, account)...)
	cmd := exec.CommandContext(ctx, s.bin(), args...)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 && strings.TrimSpace(errBuf.String()) == "" {
			return "", ErrSecretNotFound
		}
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("ошибка чтения keyring (secret-tool): %s", msg)
	}
	val := strings.TrimRight(outBuf.String(), "\r\n")
	if val == "" {
		return "", ErrSecretNotFound
	}
	return val, nil
}

// Clear removes a secret from the OS keyring.
func (s *SecretToolStore) Clear(ctx context.Context, service, account string) error {
	if !s.Available() {
		return ErrKeyringUnavailable
	}
	args := append([]string{"clear"}, secretAttrs(service, account)...)
	cmd := exec.CommandContext(ctx, s.bin(), args...)
	return cmd.Run()
}
