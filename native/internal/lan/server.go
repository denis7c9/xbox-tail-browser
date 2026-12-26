package lan

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// Controller bridges the LAN management API to the Xbox Tailscale tunnel manager.
// Every method must work independently of whether Tailscale is currently up.
type Controller interface {
	Status() TailscaleStatus
	Setup(ctx context.Context, req SetupRequest) (TailscaleStatus, error)
	ListExitNodes(ctx context.Context) ([]ExitNodeInfo, string, error)
	SetExitNode(ctx context.Context, exitIP string) (TailscaleStatus, error)
	Reconnect(ctx context.Context) (TailscaleStatus, error)
}

// CodedError carries a machine-readable error code and actionable hint for CLI/JSON.
type CodedError struct {
	HTTPStatus int
	Code       string
	Message    string
	Hint       string
}

func (e *CodedError) Error() string {
	return e.Message
}

// IsLocalIP allows only RFC1918 private IPv4 and IPv4 loopback addresses.
// Public IPs and Tailscale CGNAT (100.64.0.0/10) are rejected for LAN management.
func IsLocalIP(ipStr string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return addr.Is4() && (addr.IsPrivate() || addr.IsLoopback())
}

// LocalPrivateIPv4s discovers private RFC1918 IPv4 addresses via Go's net package,
// without relying on UWP WiFi or NetworkInformation APIs.
func LocalPrivateIPv4s() []string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil {
			continue
		}
		addr, ok := netip.AddrFromSlice(ipNet.IP)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if !addr.Is4() || !addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
			continue
		}
		s := addr.String()
		if _, exists := seen[s]; !exists {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

type pairStartRequest struct {
	ClientName  string `json:"client_name"`
	ClientPub   string `json:"client_pub"`
	ClientNonce string `json:"client_nonce"`
	PollSecret  string `json:"poll_secret"`
}

type pairStartResponse struct {
	PairID       string `json:"pair_id"`
	ServerNonce  string `json:"server_nonce"`
	ServerProof  string `json:"server_proof"`
	SAS          string `json:"sas"`
	ExpiresInSec int    `json:"expires_in_sec"`
}

type pairVerifyRequest struct {
	PairID      string `json:"pair_id"`
	PollSecret  string `json:"poll_secret"`
	ClientProof string `json:"client_proof"`
	ClientSig   string `json:"client_sig"`
}

type pairPollRequest struct {
	PairID     string `json:"pair_id"`
	PollSecret string `json:"poll_secret"`
}

type pairPollResponse struct {
	Status   string `json:"status"`
	DeviceID string `json:"device_id,omitempty"`
	Token    string `json:"token,omitempty"`
}

type revokeRequest struct {
	DeviceID string `json:"device_id"`
}

type apiErrorBody struct {
	OK      bool             `json:"ok"`
	Code    string           `json:"code"`
	Message string           `json:"message"`
	Hint    string           `json:"hint,omitempty"`
	Status  *TailscaleStatus `json:"status,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeAPIError(w http.ResponseWriter, status int, code, message, hint string, ts *TailscaleStatus) {
	writeJSON(w, status, apiErrorBody{
		OK:      false,
		Code:    code,
		Message: RedactSecrets(message),
		Hint:    RedactSecrets(hint),
		Status:  ts,
	})
}

func readJSONBody(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) bool {
	data, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "не удалось прочитать запрос", "", nil)
		return false
	}
	if int64(len(data)) > maxBytes {
		writeAPIError(w, http.StatusRequestEntityTooLarge, "request_too_large", "запрос слишком большой", "", nil)
		return false
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return true
	}
	if err := json.Unmarshal(data, dst); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_json", "некорректный JSON", "", nil)
		return false
	}
	return true
}

// NewHandler builds the TLS 1.3 LAN management HTTP handler.
func NewHandler(trust *TrustStore, ctrl Controller) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		if !IsLocalIP(host) {
			writeAPIError(w, http.StatusForbidden, "lan_only", "управление доступно только из локальной сети IPv4", "", nil)
			return
		}

		// Pairing endpoints are gated by on-demand TV window + mutual proof.
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/pair/start":
			handlePairStart(w, r, host, trust)
			return
		case r.Method == http.MethodPost && r.URL.Path == "/v1/pair/verify":
			handlePairVerify(w, r, trust)
			return
		case r.Method == http.MethodPost && r.URL.Path == "/v1/pair/poll":
			handlePairPoll(w, r, trust)
			return
		}

		_, callerDeviceID, ok := trust.Authenticate(r.Header.Get("Authorization"))
		if !ok {
			writeAPIError(w, http.StatusUnauthorized, "unauthorized", "ПК не сопряжён или доступ отозван", "Нажмите «Настроить с ПК» на Xbox и выполните xbox-tail pair <IP>.", nil)
			return
		}

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/status":
			st := ctrl.Status()
			writeJSON(w, http.StatusOK, ActionResponse{OK: true, Code: "ok", Status: st})
			return

		case r.Method == http.MethodPost && r.URL.Path == "/v1/setup":
			var req SetupRequest
			if !readJSONBody(w, r, &req, MaxBodyBytes) {
				return
			}
			st, err := ctrl.Setup(r.Context(), req)
			req.AuthKey = "" // Scrub immediately after handoff.
			respondControllerResult(w, st, err)
			return

		case r.Method == http.MethodGet && r.URL.Path == "/v1/exit-nodes":
			nodes, activeIP, err := ctrl.ListExitNodes(r.Context())
			if err != nil {
				st := ctrl.Status()
				respondControllerError(w, &st, err)
				return
			}
			if nodes == nil {
				nodes = []ExitNodeInfo{}
			}
			writeJSON(w, http.StatusOK, ExitNodesResponse{OK: true, ActiveIP: activeIP, ExitNodes: nodes})
			return

		case r.Method == http.MethodPost && r.URL.Path == "/v1/exit-node":
			var req ExitNodeSetRequest
			if !readJSONBody(w, r, &req, MaxBodyBytes) {
				return
			}
			st, err := ctrl.SetExitNode(r.Context(), strings.TrimSpace(req.ExitIP))
			respondControllerResult(w, st, err)
			return

		case r.Method == http.MethodPost && r.URL.Path == "/v1/reconnect":
			st, err := ctrl.Reconnect(r.Context())
			respondControllerResult(w, st, err)
			return

		case r.Method == http.MethodGet && r.URL.Path == "/v1/devices":
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "devices": trust.ListDevices()})
			return

		case r.Method == http.MethodPost && r.URL.Path == "/v1/devices/revoke":
			handleRevoke(w, r, trust, callerDeviceID)
			return

		case r.Method == http.MethodPost && r.URL.Path == "/v1/devices/revoke-all":
			count, err := trust.RevokeAll()
			if err != nil {
				writeAPIError(w, http.StatusInternalServerError, "internal", err.Error(), "", nil)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "revoked": count})
			return

		default:
			writeAPIError(w, http.StatusNotFound, "not_found", "неизвестный маршрут", "", nil)
			return
		}
	})
}

func respondControllerResult(w http.ResponseWriter, st TailscaleStatus, err error) {
	if err != nil {
		respondControllerError(w, &st, err)
		return
	}
	writeJSON(w, http.StatusOK, ActionResponse{
		OK:      true,
		Code:    "ok",
		Message: RedactSecrets(st.Message),
		Hint:    RedactSecrets(st.Hint),
		Status:  st,
	})
}

func respondControllerError(w http.ResponseWriter, st *TailscaleStatus, err error) {
	var ce *CodedError
	if errors.As(err, &ce) {
		httpStatus := ce.HTTPStatus
		if httpStatus == 0 {
			httpStatus = http.StatusBadGateway
		}
		writeAPIError(w, httpStatus, ce.Code, ce.Message, ce.Hint, st)
		return
	}
	code := FailureInternal
	hint := ""
	if st != nil {
		if st.FailureKind != "" {
			code = st.FailureKind
		}
		hint = st.Hint
	}
	httpStatus := http.StatusBadGateway
	switch code {
	case FailureInvalidExitNode:
		httpStatus = http.StatusBadRequest
	case FailureRegistrationRequired, FailureAuthFailed:
		httpStatus = http.StatusUnauthorized
	case FailureApprovalPending:
		httpStatus = http.StatusAccepted
	case FailureNetworkUnreachable, FailureExitNodeUnavailable, FailureRouteUnavailable:
		httpStatus = http.StatusServiceUnavailable
	case FailureCanceled:
		httpStatus = http.StatusRequestTimeout
	}
	writeAPIError(w, httpStatus, code, err.Error(), hint, st)
}

func handlePairStart(w http.ResponseWriter, r *http.Request, clientIP string, trust *TrustStore) {
	var req pairStartRequest
	if !readJSONBody(w, r, &req, 4096) {
		return
	}
	pairID, serverNonce, serverProof, sas, exp, err := trust.StartPairing(req.ClientName, clientIP, req.ClientPub, req.ClientNonce, req.PollSecret)
	if err != nil {
		status := http.StatusBadRequest
		code := "pair_error"
		switch {
		case errors.Is(err, ErrPairingClosed):
			status = http.StatusForbidden
			code = "pairing_closed"
		case errors.Is(err, ErrPairingBusy), errors.Is(err, ErrPairingRateLimited):
			status = http.StatusTooManyRequests
			code = "pairing_busy"
		case errors.Is(err, ErrPairingLimit):
			status = http.StatusConflict
			code = "pairing_limit"
		}
		writeAPIError(w, status, code, err.Error(), "", nil)
		return
	}
	writeJSON(w, http.StatusOK, pairStartResponse{
		PairID:       pairID,
		ServerNonce:  serverNonce,
		ServerProof:  serverProof,
		SAS:          sas,
		ExpiresInSec: exp,
	})
}

func handlePairVerify(w http.ResponseWriter, r *http.Request, trust *TrustStore) {
	var req pairVerifyRequest
	if !readJSONBody(w, r, &req, 4096) {
		return
	}
	if err := trust.VerifyPairing(req.PairID, req.PollSecret, req.ClientProof, req.ClientSig); err != nil {
		status := http.StatusForbidden
		code := "pair_verify_failed"
		if errors.Is(err, ErrPairingClosed) {
			code = "pairing_closed"
		} else if errors.Is(err, ErrPairingNotFound) {
			status = http.StatusNotFound
			code = "pairing_not_found"
		}
		writeAPIError(w, status, code, err.Error(), "", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": "pending"})
}

func handlePairPoll(w http.ResponseWriter, r *http.Request, trust *TrustStore) {
	var req pairPollRequest
	if !readJSONBody(w, r, &req, 2048) {
		return
	}
	st, devID, tok, err := trust.PollPairing(req.PairID, req.PollSecret)
	if err != nil {
		status := http.StatusUnauthorized
		code := "pair_poll_failed"
		if errors.Is(err, ErrPairingNotFound) {
			status = http.StatusNotFound
			code = "pairing_not_found"
		}
		writeAPIError(w, status, code, err.Error(), "", nil)
		return
	}
	writeJSON(w, http.StatusOK, pairPollResponse{
		Status:   st,
		DeviceID: devID,
		Token:    tok,
	})
}

func handleRevoke(w http.ResponseWriter, r *http.Request, trust *TrustStore, callerDeviceID string) {
	var req revokeRequest
	if !readJSONBody(w, r, &req, 2048) {
		return
	}
	targetID := strings.TrimSpace(req.DeviceID)
	if targetID == "" {
		targetID = callerDeviceID
	}
	if targetID == "" {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "укажите device_id или --all", "", nil)
		return
	}
	removed, err := trust.RevokeDevice(targetID)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "internal", err.Error(), "", nil)
		return
	}
	if !removed {
		writeAPIError(w, http.StatusNotFound, "not_found", "устройство не найдено", "", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "revoked": 1, "device_id": targetID})
}

// Server wraps the TLS 1.3 LAN management server running on Xbox.
type Server struct {
	Trust    *TrustStore
	Addr     string
	Port     string
	listener net.Listener
	httpSrv  *http.Server
}

// StartServer starts a TLS 1.3 LAN management server on listenAddr (e.g. ":8744" or "127.0.0.1:0").
func StartServer(listenAddr, stateDir string, ctrl Controller, onChange func()) (*Server, error) {
	if listenAddr == "" {
		listenAddr = ":" + DefaultPort
	}
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return nil, errors.New("некорректный адрес прослушивания LAN")
	}
	if host != "" && host != "0.0.0.0" && !IsLocalIP(host) {
		return nil, errors.New("LAN-сервер может слушать только локальный IPv4")
	}
	cert, err := LoadOrCreateIdentity(stateDir)
	if err != nil {
		return nil, err
	}
	trust, err := NewTrustStore(stateDir, cert.Certificate[0])
	if err != nil {
		return nil, err
	}
	if onChange != nil {
		trust.SetOnChange(onChange)
	}
	rawLn, err := net.Listen("tcp4", listenAddr)
	if err != nil {
		return nil, err
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	}
	tlsLn := tls.NewListener(rawLn, tlsCfg)
	httpSrv := &http.Server{
		Handler:           NewHandler(trust, ctrl),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      90 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8192,
	}
	_, port, _ := net.SplitHostPort(rawLn.Addr().String())
	s := &Server{
		Trust:    trust,
		Addr:     rawLn.Addr().String(),
		Port:     port,
		listener: tlsLn,
		httpSrv:  httpSrv,
	}
	go func() {
		_ = httpSrv.Serve(tlsLn)
	}()
	return s, nil
}

// Close shuts down the LAN server gracefully.
func (s *Server) Close() error {
	if s == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return s.httpSrv.Shutdown(ctx)
}
