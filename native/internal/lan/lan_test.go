package lan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type stubController struct {
	mu           sync.Mutex
	status       TailscaleStatus
	setupCalls   int
	lastSetupReq SetupRequest
	setupErr     error
	exits        []ExitNodeInfo
	exitsErr     error
	reconnectErr error
	setExitErr   error
}

func (c *stubController) Status() TailscaleStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.status
}

func (c *stubController) Setup(_ context.Context, req SetupRequest) (TailscaleStatus, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setupCalls++
	c.lastSetupReq = req
	if c.setupErr != nil {
		return c.status, c.setupErr
	}
	c.status.Registered = true
	c.status.Connected = true
	c.status.State = "connected"
	c.status.ExitIP = req.ExitIP
	c.status.HasExit = req.ExitIP != ""
	c.status.Message = "Подключено"
	return c.status, nil
}

func (c *stubController) ListExitNodes(_ context.Context) ([]ExitNodeInfo, string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.exitsErr != nil {
		return nil, c.status.ExitIP, c.exitsErr
	}
	return c.exits, c.status.ExitIP, nil
}

func (c *stubController) SetExitNode(_ context.Context, exitIP string) (TailscaleStatus, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.setExitErr != nil {
		return c.status, c.setExitErr
	}
	c.status.ExitIP = exitIP
	c.status.HasExit = exitIP != ""
	return c.status, nil
}

func (c *stubController) Reconnect(_ context.Context) (TailscaleStatus, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reconnectErr != nil {
		return c.status, c.reconnectErr
	}
	c.status.Connected = true
	c.status.State = "connected"
	return c.status, nil
}

func TestIsLocalIP(t *testing.T) {
	for _, tc := range []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", true},
		{"192.168.1.25", true},
		{"10.0.0.5", true},
		{"172.16.4.10", true},
		{"100.72.33.44", false}, // Tailscale CGNAT must be rejected for LAN-only API
		{"100.64.0.1", false},
		{"169.254.1.1", false},
		{"8.8.8.8", false},
		{"::1", false},
		{"not-an-ip", false},
	} {
		if got := IsLocalIP(tc.ip); got != tc.want {
			t.Errorf("IsLocalIP(%q) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestMutualAuthPairingAndTrustedLifecycle(t *testing.T) {
	dir := t.TempDir()
	ctrl := &stubController{
		status: TailscaleStatus{
			State:       "error",
			Registered:  false,
			Connected:   false,
			FailureKind: FailureNetworkUnreachable,
			Message:     "Сеть недоступна",
		},
	}
	srv, err := StartServer("127.0.0.1:0", dir, ctrl, nil)
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	ctx := t.Context()

	// 1. Pairing must be rejected when on-demand window is closed.
	if _, err := StartAndVerifyPair(ctx, srv.Addr, "workstation", "123456"); err == nil {
		t.Fatal("pairing succeeded while window was closed")
	} else {
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Code != "pairing_closed" {
			t.Fatalf("expected pairing_closed, got %v", err)
		}
	}

	// 2. Open pairing window on Xbox -> wrong code must fail client-side server auth BEFORE verify!
	code, _, err := srv.Trust.OpenPairingWindow(60 * time.Second)
	if err != nil {
		t.Fatalf("OpenPairingWindow: %v", err)
	}
	wrongCode := "000000"
	if NormalizePairCode(code) == wrongCode {
		wrongCode = "999999"
	}
	if _, err := StartAndVerifyPair(ctx, srv.Addr, "workstation", wrongCode); err == nil {
		t.Fatal("pairing accepted wrong code")
	} else {
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Code != "server_auth_failed" {
			t.Fatalf("expected server_auth_failed on wrong code, got %v", err)
		}
	}
	// Because PC rejected server_proof, TV must NOT have a pending approval card.
	if _, _, _, pending := srv.Trust.PairingWindowState(); pending != nil {
		t.Fatalf("unexpected pending pair after failed server auth: %+v", pending)
	}

	// 3. Valid code (after rate-limit window) -> mutual auth succeeds -> TV shows pending request -> explicit TV approval.
	time.Sleep(550 * time.Millisecond)
	sess, err := StartAndVerifyPair(ctx, srv.Addr, "workstation", code)
	if err != nil {
		t.Fatalf("StartAndVerifyPair: %v", err)
	}
	open, _, _, pending := srv.Trust.PairingWindowState()
	if !open || pending == nil || pending.SAS != sess.SAS || pending.ClientName != "workstation" {
		t.Fatalf("unexpected pending view: open=%v pending=%+v sas=%s", open, pending, sess.SAS)
	}

	// Poll before approval returns pending with no token.
	pr, err := sess.Poll(ctx)
	if err != nil || pr.Status != "pending" || pr.Token != "" {
		t.Fatalf("poll before approval: %+v err=%v", pr, err)
	}

	// Explicit TV approval issues device token once and closes pairing window.
	if _, err := srv.Trust.ApprovePairing(pending.ID); err != nil {
		t.Fatalf("ApprovePairing: %v", err)
	}
	pr, err = sess.Poll(ctx)
	if err != nil || pr.Status != "approved" || !strings.HasPrefix(pr.Token, DeviceTokenPrefix) || pr.DeviceID == "" {
		t.Fatalf("poll after approval: %+v err=%v", pr, err)
	}
	// Second poll must not re-deliver token.
	if _, err := sess.Poll(ctx); err == nil {
		t.Fatal("second poll unexpectedly succeeded")
	}

	// Verify trusted.json on disk NEVER contains raw bearer token.
	rawTrusted, err := os.ReadFile(filepath.Join(dir, "trusted.json"))
	if err != nil {
		t.Fatalf("read trusted.json: %v", err)
	}
	if strings.Contains(string(rawTrusted), pr.Token) {
		t.Fatal("raw device token leaked into trusted.json on disk")
	}

	// 4. LAN management must work even while Tailscale is down/unregistered.
	authCfg := AuthConfig{Address: srv.Addr, CertSHA256: sess.CertSHA256, Token: pr.Token}
	st, err := FetchStatus(ctx, authCfg)
	if err != nil {
		t.Fatalf("FetchStatus while Tailscale down: %v", err)
	}
	if st.Connected || st.FailureKind != FailureNetworkUnreachable {
		t.Fatalf("unexpected status: %+v", st)
	}

	// 5. Wrong TLS cert pin must reject connection BEFORE sending auth key!
	badPinCfg := AuthConfig{
		Address:    srv.Addr,
		CertSHA256: strings.Repeat("a", 64),
		Token:      pr.Token,
	}
	secretKey := "tskey-auth-kSecretNeverSendToMITM"
	if _, err := Setup(ctx, badPinCfg, SetupRequest{AuthKey: secretKey, ExitIP: "100.72.33.44"}); err == nil {
		t.Fatal("Setup succeeded with wrong TLS cert pin")
	}
	if ctrl.setupCalls != 0 {
		t.Fatalf("Setup reached server despite pin mismatch (%d calls)", ctrl.setupCalls)
	}

	// 6. Valid pinned TLS Setup transfers key safely and never echoes it back.
	setupResp, err := Setup(ctx, authCfg, SetupRequest{AuthKey: secretKey, ExitIP: "100.72.33.44"})
	if err != nil || !setupResp.OK {
		t.Fatalf("Setup failed: %+v err=%v", setupResp, err)
	}
	if strings.Contains(setupResp.Message, secretKey) || strings.Contains(setupResp.Status.Message, secretKey) {
		t.Fatal("auth key leaked in setup response")
	}

	// 7. Revoke immediately invalidates further LAN access.
	revoked, err := RevokeDevice(ctx, authCfg, "", false)
	if err != nil || revoked != 1 {
		t.Fatalf("RevokeDevice: count=%d err=%v", revoked, err)
	}
	if _, err := FetchStatus(ctx, authCfg); err == nil {
		t.Fatal("revoked device still authenticated")
	}
}

func TestPairingWindowTimeoutAndBruteForceLockout(t *testing.T) {
	cert, err := LoadOrCreateIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	ts, err := NewTrustStore("", cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	ts.SetNowFunc(func() time.Time { return now })

	if _, _, err := ts.OpenPairingWindow(30 * time.Second); err != nil {
		t.Fatal(err)
	}
	// Advance clock past TTL -> window auto-closes.
	now = now.Add(31 * time.Second)
	open, code, rem, _ := ts.PairingWindowState()
	if open || code != "" || rem != 0 {
		t.Fatalf("window did not expire: open=%v code=%q rem=%d", open, code, rem)
	}

	// Reopen and send MaxPairFailures bad client proofs -> window must lock out.
	if _, _, err := ts.OpenPairingWindow(60 * time.Second); err != nil {
		t.Fatal(err)
	}
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pubDER, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pubB64 := base64.StdEncoding.EncodeToString(pubDER)

	for i := range MaxPairFailures {
		now = now.Add(time.Second)
		pairID, _, _, _, _, err := ts.StartPairing("rogue-pc", "192.168.1.99", pubB64, strings.Repeat("a", 32), strings.Repeat("b", 48))
		if err != nil {
			t.Fatalf("attempt %d StartPairing: %v", i, err)
		}
		err = ts.VerifyPairing(pairID, strings.Repeat("b", 48), strings.Repeat("0", 64), base64.StdEncoding.EncodeToString([]byte("bad")))
		if !errors.Is(err, ErrPairingProofFailed) {
			t.Fatalf("attempt %d expected ErrPairingProofFailed, got %v", i, err)
		}
	}
	open, code, _, _ = ts.PairingWindowState()
	if open || code != "" {
		t.Fatalf("pairing window stayed open after %d failed proofs", MaxPairFailures)
	}
}

func TestHandlerRejectsNonLANRemoteAddr(t *testing.T) {
	cert, err := LoadOrCreateIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	ts, _ := NewTrustStore("", cert.Certificate[0])
	h := NewHandler(ts, &stubController{})

	for _, remote := range []string{"8.8.8.8:12345", "100.72.33.44:54321"} {
		req := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
		req.RemoteAddr = remote
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("remote %s: status=%d, want 403", remote, rec.Code)
		}
	}
}

func TestRedactSecrets(t *testing.T) {
	raw := "failed with tskey-auth-k1234567890abcdef and tskey-client-kABCDEF123456 and xtb1_abcdefghijklmnopqrstuvwxyz012345 and Bearer SuperSecretToken123 client_secret=my-top-secret"
	redacted := RedactSecrets(raw, "custom-secret-value")
	for _, forbidden := range []string{
		"tskey-auth-k1234567890abcdef",
		"tskey-client-kABCDEF123456",
		"xtb1_abcdefghijklmnopqrstuvwxyz012345",
		"SuperSecretToken123",
		"my-top-secret",
	} {
		if strings.Contains(redacted, forbidden) {
			t.Errorf("secret %q survived redaction: %s", forbidden, redacted)
		}
	}
}
