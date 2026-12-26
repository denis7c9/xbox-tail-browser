package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"xbox-tail-browser/native/internal/lan"
	"xbox-tail-browser/native/internal/tailscale"
)

type memSecretStore struct {
	mu        sync.Mutex
	available bool
	items     map[string]string
}

func newMemSecretStore(avail bool) *memSecretStore {
	return &memSecretStore{available: avail, items: map[string]string{}}
}

func (m *memSecretStore) Available() bool { return m.available }
func (m *memSecretStore) Store(_ context.Context, service, account, _, secret string) error {
	if !m.available {
		return tailscale.ErrKeyringUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.items[service+"/"+account] = secret
	return nil
}
func (m *memSecretStore) Lookup(_ context.Context, service, account string) (string, error) {
	if !m.available {
		return "", tailscale.ErrKeyringUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.items[service+"/"+account]
	if !ok {
		return "", tailscale.ErrSecretNotFound
	}
	return v, nil
}
func (m *memSecretStore) Clear(_ context.Context, service, account string) error {
	if !m.available {
		return tailscale.ErrKeyringUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.items, service+"/"+account)
	return nil
}

type fakeXboxController struct {
	mu           sync.Mutex
	status       lan.TailscaleStatus
	exits        []lan.ExitNodeInfo
	exitsErr     error
	setupKeys    []string
	reconnectCnt int
}

func (f *fakeXboxController) Status() lan.TailscaleStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status
}

func (f *fakeXboxController) Setup(_ context.Context, req lan.SetupRequest) (lan.TailscaleStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.setupKeys = append(f.setupKeys, req.AuthKey)
	f.status.Registered = true
	f.status.Connected = true
	f.status.State = "connected"
	f.status.ExitIP = req.ExitIP
	f.status.HasExit = req.ExitIP != ""
	f.status.ExitOnline = req.ExitIP != ""
	f.status.RouteReady = true
	f.status.Generation++
	f.status.FailureKind = ""
	f.status.Message = "Подключено через " + req.ExitIP
	return f.status, nil
}

func (f *fakeXboxController) ListExitNodes(_ context.Context) ([]lan.ExitNodeInfo, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.exitsErr != nil {
		return nil, f.status.ExitIP, f.exitsErr
	}
	return f.exits, f.status.ExitIP, nil
}

func (f *fakeXboxController) SetExitNode(_ context.Context, exitIP string) (lan.TailscaleStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status.ExitIP = exitIP
	f.status.HasExit = exitIP != ""
	f.status.Generation++
	return f.status, nil
}

func (f *fakeXboxController) Reconnect(_ context.Context) (lan.TailscaleStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reconnectCnt++
	f.status.Connected = true
	f.status.State = "connected"
	f.status.FailureKind = ""
	f.status.Message = "Восстановлено"
	return f.status, nil
}

func runCLI(args []string, stdin string, isTTY bool, deps cliDeps) (int, string, string) {
	var out, errBuf bytes.Buffer
	code := run(args, strings.NewReader(stdin), &out, &errBuf, isTTY, isTTY, deps)
	return code, out.String(), errBuf.String()
}

func TestCLISecretsNeverAcceptedInArgsOrLeaked(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	deps := cliDeps{Secrets: newMemSecretStore(true)}

	for _, args := range [][]string{
		{"--config", cfgPath, "--json", "pair", "127.0.0.1", "--pair-code", "123456"},
		{"--config", cfgPath, "--json", "oauth", "set", "--client-id", "cid", "--client-secret", "tskey-client-kLeak"},
		{"--config", cfgPath, "--json", "setup", "--auth-key", "tskey-auth-kLeak"},
	} {
		code, stdout, stderr := runCLI(args, "", false, deps)
		if code != exitUsage {
			t.Errorf("args %v: exit=%d, want %d (out=%s err=%s)", args, code, exitUsage, stdout, stderr)
		}
		if strings.Contains(stdout+stderr, "tskey-") {
			t.Errorf("args %v leaked secret in output: %s %s", args, stdout, stderr)
		}
	}

	// Unavailable keyring must refuse to store OAuth secret in plaintext.
	noKeyringDeps := cliDeps{Secrets: newMemSecretStore(false)}
	code, stdout, _ := runCLI([]string{"--config", cfgPath, "--json", "oauth", "set", "--client-id", "cid", "--secret-stdin"}, "tskey-client-kSuperSecret\n", false, noKeyringDeps)
	if code != exitTailscale || !strings.Contains(stdout, "keyring_unavailable") {
		t.Fatalf("expected keyring_unavailable, got code=%d out=%s", code, stdout)
	}
	if _, err := os.Stat(cfgPath); err == nil {
		t.Fatal("config.json should not be created when keyring is unavailable")
	}
}

func TestCLIEndToEndPairOAuthSetupExitNodeReconnectRevoke(t *testing.T) {
	xboxDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	ctrl := &fakeXboxController{
		status: lan.TailscaleStatus{
			State:       "unregistered",
			Registered:  false,
			Connected:   false,
			FailureKind: lan.FailureRegistrationRequired,
		},
		exits: []lan.ExitNodeInfo{
			{ID: "n1", Hostname: "exit-one", IP: "100.72.33.44", Online: true},
			{ID: "n2", Hostname: "exit-two", IP: "100.72.33.45", Online: true},
		},
	}
	srv, err := lan.StartServer("127.0.0.1:0", xboxDir, ctrl, nil)
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()
	host, port, _ := net.SplitHostPort(srv.Addr)

	const oauthSecret = "tskey-client-kSecretOAuthValue999"
	const mintedAuthKey = "tskey-auth-kMintedOneTimeKey888"
	var mintCalls atomic.Int32
	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/oauth/token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"at-secret","token_type":"Bearer","expires_in":3600}`)
		case "/api/v2/tailnet/-/keys":
			mintCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"kid1","key":"`+mintedAuthKey+`"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer oauthSrv.Close()

	singleExitJSON := []byte(`{
		"BackendState": "Running",
		"Peer": {
			"p1": {"ID": "n1", "HostName": "exit-one", "DNSName": "exit-one.example.ts.net.", "TailscaleIPs": ["100.72.33.44"], "Online": true, "ExitNodeOption": true}
		}
	}`)
	multiExitJSON := []byte(`{
		"BackendState": "Running",
		"Peer": {
			"p1": {"ID": "n1", "HostName": "exit-one", "TailscaleIPs": ["100.72.33.44"], "Online": true, "ExitNodeOption": true},
			"p2": {"ID": "n2", "HostName": "exit-two", "TailscaleIPs": ["100.72.33.45"], "Online": true, "ExitNodeOption": true}
		}
	}`)

	secrets := newMemSecretStore(true)
	statusJSON := singleExitJSON
	deps := cliDeps{
		Secrets:      secrets,
		StatusRunner: func(context.Context) ([]byte, error) { return statusJSON, nil },
		OAuthClient:  &tailscale.OAuthClient{BaseURL: oauthSrv.URL, HTTPClient: oauthSrv.Client()},
		PollInterval: 20 * time.Millisecond,
	}

	// 1. Pair with explicit TV approval.
	pairCode, _, err := srv.Trust.OpenPairingWindow(60 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for range 100 {
			if _, _, _, p := srv.Trust.PairingWindowState(); p != nil {
				_, _ = srv.Trust.ApprovePairing(p.ID)
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
	}()
	code, out, errOut := runCLI([]string{"--config", cfgPath, "--port", port, "--json", "pair", host, "--name", "devbox", "--pair-code-stdin"}, pairCode+"\n", false, deps)
	if code != exitOK {
		t.Fatalf("pair failed: code=%d out=%s err=%s", code, out, errOut)
	}
	// SAS must be visible on stderr BEFORE TV approval even in --json mode, while stdout remains valid JSON.
	if !strings.Contains(errOut, "Код сверки (SAS):") {
		t.Fatalf("expected SAS on stderr in --json pair mode, got stderr=%q", errOut)
	}
	var pairEnv jsonEnvelope
	if err := json.Unmarshal([]byte(out), &pairEnv); err != nil || !pairEnv.OK {
		t.Fatalf("pair --json stdout must remain pure valid JSON: err=%v out=%q", err, out)
	}
	rawCfg, _ := os.ReadFile(cfgPath)
	if strings.Contains(string(rawCfg), lan.DeviceTokenPrefix) {
		t.Fatal("LAN device token written to config.json despite keyring being available")
	}

	// 2. Configure OAuth secret in keyring.
	code, out, errOut = runCLI([]string{"--config", cfgPath, "--json", "oauth", "set", "--client-id", "cid-test", "--tag", "tag:xbox-browser", "--secret-stdin"}, oauthSecret+"\n", false, deps)
	if code != exitOK {
		t.Fatalf("oauth set failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if strings.Contains(out+errOut, oauthSecret) {
		t.Fatal("oauth secret leaked in CLI output")
	}
	rawCfg, _ = os.ReadFile(cfgPath)
	if strings.Contains(string(rawCfg), oauthSecret) {
		t.Fatal("oauth secret leaked into config.json")
	}

	// 3. Status works over LAN even while Tailscale is unregistered/down.
	code, out, errOut = runCLI([]string{"--config", cfgPath, "--json", "status"}, "", false, deps)
	if code != exitOK {
		t.Fatalf("status failed while Tailscale down: code=%d out=%s err=%s", code, out, errOut)
	}
	var env jsonEnvelope
	if err := json.Unmarshal([]byte(out), &env); err != nil || !env.OK {
		t.Fatalf("bad status JSON: %v %s", err, out)
	}

	// 4. Multiple Exit Nodes in --json mode returns exit code 6 + candidates.
	statusJSON = multiExitJSON
	code, out, _ = runCLI([]string{"--config", cfgPath, "--json", "setup"}, "", false, deps)
	if code != exitExitNode || !strings.Contains(out, "multiple_exit_nodes") {
		t.Fatalf("expected multiple_exit_nodes (exit 6), got code=%d out=%s", code, out)
	}
	if mintCalls.Load() != 0 {
		t.Fatal("must not mint auth key before exit node selection succeeds")
	}

	// 5. Single Exit Node auto-discovered -> mints ONE key, sets up Xbox, no leaks!
	statusJSON = singleExitJSON
	code, out, errOut = runCLI([]string{"--config", cfgPath, "--json", "setup"}, "", false, deps)
	if code != exitOK {
		t.Fatalf("setup failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if mintCalls.Load() != 1 {
		t.Fatalf("expected 1 OAuth key mint, got %d", mintCalls.Load())
	}
	if strings.Contains(out+errOut, mintedAuthKey) || strings.Contains(out+errOut, oauthSecret) {
		t.Fatalf("secret leaked in setup output: %s %s", out, errOut)
	}

	// 6. Second setup when already registered -> MUST NOT mint another auth key!
	code, out, errOut = runCLI([]string{"--config", cfgPath, "--json", "setup"}, "", false, deps)
	if code != exitOK {
		t.Fatalf("second setup failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if mintCalls.Load() != 1 {
		t.Fatalf("second setup minted extra auth key! total=%d", mintCalls.Load())
	}

	// 7. exit-node list & set by hostname.
	code, out, errOut = runCLI([]string{"--config", cfgPath, "--json", "exit-node", "list"}, "", false, deps)
	if code != exitOK || !strings.Contains(out, "exit-two") {
		t.Fatalf("exit-node list failed: code=%d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = runCLI([]string{"--config", cfgPath, "--json", "exit-node", "set", "exit-two"}, "", false, deps)
	if code != exitOK || !strings.Contains(out, "100.72.33.45") {
		t.Fatalf("exit-node set failed: code=%d out=%s err=%s", code, out, errOut)
	}

	// 8. reconnect works over LAN.
	code, out, errOut = runCLI([]string{"--config", cfgPath, "--json", "reconnect"}, "", false, deps)
	if code != exitOK || ctrl.reconnectCnt != 1 {
		t.Fatalf("reconnect failed: code=%d cnt=%d out=%s err=%s", code, ctrl.reconnectCnt, out, errOut)
	}

	// 9. devices & revoke cleans both Xbox trust and local config.
	code, out, errOut = runCLI([]string{"--config", cfgPath, "--json", "devices"}, "", false, deps)
	if code != exitOK || !strings.Contains(out, "devbox") {
		t.Fatalf("devices failed: code=%d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = runCLI([]string{"--config", cfgPath, "--json", "revoke", "--all"}, "", false, deps)
	if code != exitOK {
		t.Fatalf("revoke failed: code=%d out=%s err=%s", code, out, errOut)
	}
	code, _, _ = runCLI([]string{"--config", cfgPath, "--json", "status"}, "", false, deps)
	if code != exitAuthLAN {
		t.Fatalf("status after revoke should return exitAuthLAN (3), got %d", code)
	}
}

func TestCLIPairRequiresKeyringUnlessExplicitPlaintextFlag(t *testing.T) {
	xboxDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	ctrl := &fakeXboxController{}
	srv, err := lan.StartServer("127.0.0.1:0", xboxDir, ctrl, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	host, port, _ := net.SplitHostPort(srv.Addr)

	pairCode, _, err := srv.Trust.OpenPairingWindow(60 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	noKeyringDeps := cliDeps{
		Secrets:      newMemSecretStore(false),
		PollInterval: 20 * time.Millisecond,
	}

	// 1. Without --allow-plaintext-token, pair MUST refuse BEFORE contacting Xbox!
	code, out, _ := runCLI([]string{"--config", cfgPath, "--port", port, "--json", "pair", host, "--pair-code-stdin"}, pairCode+"\n", false, noKeyringDeps)
	if code != exitTailscale || !strings.Contains(out, "keyring_unavailable") {
		t.Fatalf("expected keyring_unavailable before pairing, got code=%d out=%s", code, out)
	}
	if _, _, _, pending := srv.Trust.PairingWindowState(); pending != nil {
		t.Fatalf("CLI initiated pairing on Xbox despite missing keyring: %+v", pending)
	}
	if _, err := os.Stat(cfgPath); err == nil {
		t.Fatal("config.json must not be written when pair refused due to missing keyring")
	}

	// 2. With explicit --allow-plaintext-token, pair succeeds and persists token in 0600 config.json.
	go func() {
		for range 100 {
			if _, _, _, p := srv.Trust.PairingWindowState(); p != nil {
				_, _ = srv.Trust.ApprovePairing(p.ID)
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
	}()
	code, out, errOut := runCLI([]string{"--config", cfgPath, "--port", port, "--json", "pair", host, "--pair-code-stdin", "--allow-plaintext-token"}, pairCode+"\n", false, noKeyringDeps)
	if code != exitOK {
		t.Fatalf("pair --allow-plaintext-token failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if !strings.Contains(out, `"plaintext_storage": true`) {
		t.Fatalf("expected plaintext_storage=true in JSON output: %s", out)
	}
	rawCfg, err := os.ReadFile(cfgPath)
	if err != nil || !strings.Contains(string(rawCfg), lan.DeviceTokenPrefix) {
		t.Fatalf("expected LAN token in config.json with explicit opt-in: err=%v", err)
	}
}

type staleRegController struct {
	mu           sync.Mutex
	status       lan.TailscaleStatus
	setupCalls   int
	receivedKeys []string
}

func (s *staleRegController) Status() lan.TailscaleStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}

func (s *staleRegController) Setup(_ context.Context, req lan.SetupRequest) (lan.TailscaleStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setupCalls++
	s.receivedKeys = append(s.receivedKeys, req.AuthKey)
	if req.AuthKey == "" {
		// Simulate stale registered=true hitting NeedsLogin and clearing Registered=false.
		s.status.Registered = false
		s.status.Connected = false
		s.status.State = "error"
		s.status.FailureKind = lan.FailureRegistrationRequired
		return s.status, &lan.CodedError{
			HTTPStatus: http.StatusUnauthorized,
			Code:       lan.FailureRegistrationRequired,
			Message:    "Tailscale не зарегистрирован",
		}
	}
	s.status.Registered = true
	s.status.Connected = true
	s.status.State = "connected"
	s.status.ExitIP = req.ExitIP
	s.status.HasExit = req.ExitIP != ""
	s.status.FailureKind = ""
	return s.status, nil
}

func (s *staleRegController) ListExitNodes(_ context.Context) ([]lan.ExitNodeInfo, string, error) {
	return nil, "", nil
}

func (s *staleRegController) SetExitNode(_ context.Context, exitIP string) (lan.TailscaleStatus, error) {
	return s.status, nil
}

func (s *staleRegController) Reconnect(_ context.Context) (lan.TailscaleStatus, error) {
	return s.status, nil
}

func TestCLISetupRecoversFromStaleRegisteredOnNeedsLogin(t *testing.T) {
	xboxDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	ctrl := &staleRegController{
		status: lan.TailscaleStatus{
			State:      "disconnected",
			Registered: true,
			Connected:  false,
		},
	}
	srv, err := lan.StartServer("127.0.0.1:0", xboxDir, ctrl, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	host, port, _ := net.SplitHostPort(srv.Addr)

	var mintCalls atomic.Int32
	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/oauth/token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"at-1","token_type":"Bearer","expires_in":3600}`)
		case "/api/v2/tailnet/-/keys":
			mintCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"k2","key":"tskey-auth-kRecoveredFreshKey123"}`)
		}
	}))
	defer oauthSrv.Close()

	secrets := newMemSecretStore(true)
	deps := cliDeps{
		Secrets: secrets,
		StatusRunner: func(context.Context) ([]byte, error) {
			return []byte(`{"BackendState":"Running","Peer":{"p1":{"ID":"n1","HostName":"exit-one","TailscaleIPs":["100.72.33.44"],"Online":true,"ExitNodeOption":true}}}`), nil
		},
		OAuthClient:  &tailscale.OAuthClient{BaseURL: oauthSrv.URL, HTTPClient: oauthSrv.Client()},
		PollInterval: 15 * time.Millisecond,
	}

	pairCode, _, err := srv.Trust.OpenPairingWindow(60 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for range 100 {
			if _, _, _, p := srv.Trust.PairingWindowState(); p != nil {
				_, _ = srv.Trust.ApprovePairing(p.ID)
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
	}()
	if code, out, errOut := runCLI([]string{"--config", cfgPath, "--port", port, "--json", "pair", host, "--pair-code-stdin"}, pairCode+"\n", false, deps); code != exitOK {
		t.Fatalf("pair failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if code, out, errOut := runCLI([]string{"--config", cfgPath, "--json", "oauth", "set", "--client-id", "cid", "--tag", "tag:xbox-browser", "--secret-stdin"}, "tskey-client-kSec123\n", false, deps); code != exitOK {
		t.Fatalf("oauth set failed: code=%d out=%s err=%s", code, out, errOut)
	}

	// Setup tries without minting first -> Xbox returns registration_required (Registered=false)
	// -> CLI mints ONE fresh key and succeeds!
	code, out, errOut := runCLI([]string{"--config", cfgPath, "--json", "setup"}, "", false, deps)
	if code != exitOK {
		t.Fatalf("setup failed to recover from stale registered: code=%d out=%s err=%s", code, out, errOut)
	}
	if mintCalls.Load() != 1 || ctrl.setupCalls != 2 || ctrl.receivedKeys[0] != "" || ctrl.receivedKeys[1] != "tskey-auth-kRecoveredFreshKey123" {
		t.Fatalf("unexpected stale recovery sequence: mints=%d calls=%d keys=%v", mintCalls.Load(), ctrl.setupCalls, ctrl.receivedKeys)
	}
}
