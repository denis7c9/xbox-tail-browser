package lan

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// AuthConfig configures TLS 1.3 certificate pinning and Bearer authentication.
// Unpinned connections are always rejected.
type AuthConfig struct {
	Address    string
	CertSHA256 string
	Token      string
}

// APIError is a structured error returned by the Xbox LAN management API.
type APIError struct {
	HTTPStatus int
	Code       string
	Message    string
	Hint       string
	Status     *TailscaleStatus
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("HTTP %d (%s)", e.HTTPStatus, e.Code)
}

func (c AuthConfig) validated() (address, bearer string, verify func(tls.ConnectionState) error, err error) {
	ip, _, err := net.SplitHostPort(c.Address)
	if err != nil || !IsLocalIP(ip) {
		return "", "", nil, &APIError{
			Code:    "invalid_host",
			Message: "укажите локальный IPv4-адрес Xbox",
		}
	}
	fp := strings.ToLower(strings.TrimSpace(c.CertSHA256))
	if len(fp) != 64 {
		return "", "", nil, &APIError{
			Code:    "invalid_pin",
			Message: "некорректный SHA-256 отпечаток сертификата Xbox",
		}
	}
	if _, decErr := hex.DecodeString(fp); decErr != nil {
		return "", "", nil, &APIError{
			Code:    "invalid_pin",
			Message: "некорректный SHA-256 отпечаток сертификата Xbox",
		}
	}
	tok := strings.TrimSpace(c.Token)
	if tok == "" {
		return "", "", nil, &APIError{
			Code:    "not_paired",
			Message: "отсутствует токен доверенного ПК — выполните xbox-tail pair <IP>",
		}
	}
	return c.Address, tok, func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) != 1 {
			return errors.New("сертификат Xbox не прошёл проверку")
		}
		got := CertSHA256Hex(cs.PeerCertificates[0].Raw)
		if subtle.ConstantTimeCompare([]byte(got), []byte(fp)) != 1 {
			return errors.New("сертификат Xbox не совпадает с доверенным отпечатком (возможен MITM или переустановка)")
		}
		return nil
	}, nil
}

func newPinnedClient(verify func(tls.ConnectionState) error, timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig: &tls.Config{
				// Self-signed Xbox certificate is verified strictly via VerifyConnection pin.
				InsecureSkipVerify: true,
				MinVersion:         tls.VersionTLS13,
				VerifyConnection:   verify,
			},
		},
	}
}

func parseAPIError(statusCode int, body []byte) error {
	var parsed apiErrorBody
	if err := json.Unmarshal(body, &parsed); err == nil && (parsed.Code != "" || parsed.Message != "") {
		return &APIError{
			HTTPStatus: statusCode,
			Code:       parsed.Code,
			Message:    RedactSecrets(parsed.Message),
			Hint:       RedactSecrets(parsed.Hint),
			Status:     parsed.Status,
		}
	}
	return &APIError{
		HTTPStatus: statusCode,
		Code:       "http_error",
		Message:    RedactSecrets(strings.TrimSpace(string(body))),
	}
}

// PairSession holds the mutually verified pairing state pinned to Xbox's TLS cert.
type PairSession struct {
	Address           string
	PairID            string
	SAS               string
	CertSHA256        string
	ClientFingerprint string
	ExpiresInSec      int
	pollSecret        string
}

// PairResult is returned by PairSession.Poll.
type PairResult struct {
	Status   string // "pending", "approved", "denied", "expired"
	DeviceID string
	Token    string
}

// StartAndVerifyPair executes mutual authentication with Xbox BEFORE waiting for TV approval:
//  1. Connects over TLS 1.3 and captures the Xbox leaf certificate DER.
//  2. Generates an ECDSA P-256 client keypair and calls POST /v1/pair/start (without sending pairCode).
//  3. Verifies Xbox's server_proof (HMAC with pairCode bound to captured certDER) and SAS.
//     If a MITM or rogue server answered, pairing aborts immediately before sending client proof.
//  4. Signs and sends POST /v1/pair/verify pinned strictly to captured certDER.
func StartAndVerifyPair(ctx context.Context, address, clientName, pairCode string) (*PairSession, error) {
	ip, _, err := net.SplitHostPort(address)
	if err != nil || !IsLocalIP(ip) {
		return nil, &APIError{Code: "invalid_host", Message: "укажите локальный IPv4-адрес Xbox"}
	}
	digits := NormalizePairCode(pairCode)
	if len(digits) != 6 {
		return nil, &APIError{Code: "invalid_pair_code", Message: "код сопряжения должен состоять из 6 цифр с экрана Xbox"}
	}
	clientPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	clientPubDER, err := x509.MarshalPKIXPublicKey(&clientPriv.PublicKey)
	if err != nil {
		return nil, err
	}
	clientNonce, err := randomHex(16)
	if err != nil {
		return nil, err
	}
	pollSecret, err := randomHex(24)
	if err != nil {
		return nil, err
	}

	var capturedDER []byte
	startClient := newPinnedClient(func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) != 1 {
			return errors.New("ожидался один сертификат Xbox")
		}
		capturedDER = append([]byte(nil), cs.PeerCertificates[0].Raw...)
		return nil
	}, 10*time.Second)

	startBody, _ := json.Marshal(pairStartRequest{
		ClientName:  SanitizeClientName(clientName),
		ClientPub:   base64.StdEncoding.EncodeToString(clientPubDER),
		ClientNonce: clientNonce,
		PollSecret:  pollSecret,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+address+"/v1/pair/start", bytes.NewReader(startBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := startClient.Do(req)
	if err != nil {
		return nil, err
	}
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, 8192))
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, readErr
	}
	if resp.StatusCode != http.StatusOK {
		return nil, parseAPIError(resp.StatusCode, data)
	}
	var startOut pairStartResponse
	if err := json.Unmarshal(data, &startOut); err != nil {
		return nil, err
	}
	if len(capturedDER) == 0 || startOut.PairID == "" || startOut.ServerNonce == "" {
		return nil, &APIError{Code: "pair_protocol_error", Message: "неполный ответ сопряжения от Xbox"}
	}

	// Authenticate Xbox BEFORE revealing client proof or trusting the certificate.
	expectedServerProof := ComputeServerProof(digits, capturedDER, clientPubDER, clientNonce, startOut.ServerNonce)
	gotServerProof := strings.ToLower(strings.TrimSpace(startOut.ServerProof))
	if len(gotServerProof) != len(expectedServerProof) || subtle.ConstantTimeCompare([]byte(gotServerProof), []byte(expectedServerProof)) != 1 {
		return nil, &APIError{
			Code:    "server_auth_failed",
			Message: "проверка подлинности Xbox не пройдена: неверный код сопряжения или возможный перехват TLS",
		}
	}
	expectedSAS := ComputeSAS(capturedDER, clientPubDER, clientNonce, startOut.ServerNonce)
	if subtle.ConstantTimeCompare([]byte(expectedSAS), []byte(startOut.SAS)) != 1 {
		return nil, &APIError{
			Code:    "sas_mismatch",
			Message: "код сверки SAS не совпадает с сертификатом Xbox (возможен перехват)",
		}
	}

	certSHA := CertSHA256Hex(capturedDER)
	pinnedVerify := func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) != 1 || subtle.ConstantTimeCompare([]byte(CertSHA256Hex(cs.PeerCertificates[0].Raw)), []byte(certSHA)) != 1 {
			return errors.New("сертификат Xbox изменился во время сопряжения")
		}
		return nil
	}

	// Now prove PC identity (code + ECDSA signature) over the strictly pinned TLS channel.
	clientProof := ComputeClientProof(digits, capturedDER, clientPubDER, clientNonce, startOut.ServerNonce, startOut.PairID)
	digest := ClientProofDigest(capturedDER, startOut.PairID, clientNonce, startOut.ServerNonce)
	sig, err := ecdsa.SignASN1(rand.Reader, clientPriv, digest[:])
	if err != nil {
		return nil, err
	}
	verifyBody, _ := json.Marshal(pairVerifyRequest{
		PairID:      startOut.PairID,
		PollSecret:  pollSecret,
		ClientProof: clientProof,
		ClientSig:   base64.StdEncoding.EncodeToString(sig),
	})
	verifyClient := newPinnedClient(pinnedVerify, 10*time.Second)
	vreq, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+address+"/v1/pair/verify", bytes.NewReader(verifyBody))
	if err != nil {
		return nil, err
	}
	vreq.Header.Set("Content-Type", "application/json")
	vresp, err := verifyClient.Do(vreq)
	if err != nil {
		return nil, err
	}
	vdata, vreadErr := io.ReadAll(io.LimitReader(vresp.Body, 4096))
	_ = vresp.Body.Close()
	if vreadErr != nil {
		return nil, vreadErr
	}
	if vresp.StatusCode != http.StatusOK {
		return nil, parseAPIError(vresp.StatusCode, vdata)
	}

	return &PairSession{
		Address:           address,
		PairID:            startOut.PairID,
		SAS:               expectedSAS,
		CertSHA256:        certSHA,
		ClientFingerprint: FormatFingerprint(CertSHA256Hex(clientPubDER)),
		ExpiresInSec:      startOut.ExpiresInSec,
		pollSecret:        pollSecret,
	}, nil
}

// Poll checks whether the user approved or rejected the mutually verified request on Xbox.
func (p *PairSession) Poll(ctx context.Context) (PairResult, error) {
	wantFP := p.CertSHA256
	client := newPinnedClient(func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) != 1 || subtle.ConstantTimeCompare([]byte(CertSHA256Hex(cs.PeerCertificates[0].Raw)), []byte(wantFP)) != 1 {
			return errors.New("сертификат Xbox изменился во время сопряжения")
		}
		return nil
	}, 10*time.Second)

	payload, _ := json.Marshal(pairPollRequest{
		PairID:     p.PairID,
		PollSecret: p.pollSecret,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+p.Address+"/v1/pair/poll", bytes.NewReader(payload))
	if err != nil {
		return PairResult{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return PairResult{}, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return PairResult{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return PairResult{}, parseAPIError(resp.StatusCode, data)
	}
	var out pairPollResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return PairResult{}, err
	}
	return PairResult{
		Status:   out.Status,
		DeviceID: out.DeviceID,
		Token:    out.Token,
	}, nil
}

func doAuthedJSON(ctx context.Context, cfg AuthConfig, method, path string, reqBody any, timeout time.Duration, out any) error {
	addr, bearer, verify, err := cfg.validated()
	if err != nil {
		return err
	}
	var body io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	client := newPinnedClient(verify, timeout)
	req, err := http.NewRequestWithContext(ctx, method, "https://"+addr+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return parseAPIError(resp.StatusCode, data)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return err
		}
	}
	return nil
}

// FetchStatus queries GET /v1/status on Xbox over pinned TLS 1.3 LAN.
func FetchStatus(ctx context.Context, cfg AuthConfig) (TailscaleStatus, error) {
	var resp ActionResponse
	if err := doAuthedJSON(ctx, cfg, http.MethodGet, "/v1/status", nil, 10*time.Second, &resp); err != nil {
		return TailscaleStatus{}, err
	}
	return resp.Status, nil
}

// Setup configures Tailscale (optional one-time auth key + Exit Node) on Xbox.
func Setup(ctx context.Context, cfg AuthConfig, req SetupRequest) (ActionResponse, error) {
	var resp ActionResponse
	err := doAuthedJSON(ctx, cfg, http.MethodPost, "/v1/setup", req, 75*time.Second, &resp)
	return resp, err
}

// ListExitNodes queries GET /v1/exit-nodes from Xbox.
func ListExitNodes(ctx context.Context, cfg AuthConfig) (ExitNodesResponse, error) {
	var resp ExitNodesResponse
	err := doAuthedJSON(ctx, cfg, http.MethodGet, "/v1/exit-nodes", nil, 15*time.Second, &resp)
	return resp, err
}

// SetExitNode changes or clears the active Exit Node on Xbox.
func SetExitNode(ctx context.Context, cfg AuthConfig, exitIP string) (ActionResponse, error) {
	var resp ActionResponse
	err := doAuthedJSON(ctx, cfg, http.MethodPost, "/v1/exit-node", ExitNodeSetRequest{ExitIP: exitIP}, 60*time.Second, &resp)
	return resp, err
}

// Reconnect triggers Tailscale reconnect/repair on Xbox (works before first connect and after drop).
func Reconnect(ctx context.Context, cfg AuthConfig) (ActionResponse, error) {
	var resp ActionResponse
	err := doAuthedJSON(ctx, cfg, http.MethodPost, "/v1/reconnect", nil, 75*time.Second, &resp)
	return resp, err
}

// ListDevices queries GET /v1/devices on Xbox.
func ListDevices(ctx context.Context, cfg AuthConfig) ([]PublicDevice, error) {
	var resp struct {
		Devices []PublicDevice `json:"devices"`
	}
	if err := doAuthedJSON(ctx, cfg, http.MethodGet, "/v1/devices", nil, 10*time.Second, &resp); err != nil {
		return nil, err
	}
	return resp.Devices, nil
}

// RevokeDevice revokes one trusted PC (or caller if deviceID is empty) or all trusted PCs.
func RevokeDevice(ctx context.Context, cfg AuthConfig, deviceID string, all bool) (int, error) {
	path := "/v1/devices/revoke"
	var body any = revokeRequest{DeviceID: deviceID}
	if all {
		path = "/v1/devices/revoke-all"
		body = nil
	}
	var resp struct {
		Revoked int `json:"revoked"`
	}
	if err := doAuthedJSON(ctx, cfg, http.MethodPost, path, body, 10*time.Second, &resp); err != nil {
		return 0, err
	}
	return resp.Revoked, nil
}
