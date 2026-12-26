package lan

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

var (
	ErrPairingClosed      = errors.New("режим сопряжения не открыт: нажмите «Настроить с ПК» на Xbox")
	ErrPairingBusy        = errors.New("на Xbox уже выполняется другое сопряжение")
	ErrPairingRateLimited = errors.New("слишком частые попытки сопряжения, подождите секунду")
	ErrPairingProofFailed = errors.New("неверный код сопряжения или подпись клиента")
	ErrPairingNotFound    = errors.New("запрос сопряжения не найден или истёк")
	ErrPairingLimit       = errors.New("достигнут лимит доверенных ПК — отзовите старые устройства")
)

type pendingPair struct {
	ID              string
	ClientName      string
	ClientIP        string
	ClientPubDER    []byte
	ClientPub       *ecdsa.PublicKey
	ClientPubSHA256 string
	ClientNonce     string
	ServerNonce     string
	SAS             string
	PollSecretHash  string
	Status          string // "awaiting_proof", "pending", "approved", "denied", "expired"
	CreatedAt       time.Time
	ExpiresAt       time.Time
	IssuedDeviceID  string
	IssuedToken     string
}

type trustedFile struct {
	Devices []TrustedDevice `json:"devices"`
}

// CertSHA256Hex returns the full lowercase 64-char hex SHA-256 of DER bytes.
func CertSHA256Hex(der []byte) string {
	h := sha256.Sum256(der)
	return hex.EncodeToString(h[:])
}

// FormatFingerprint formats a 64-char hex SHA-256 into compact uppercase groups.
func FormatFingerprint(sha256Hex string) string {
	s := strings.ToUpper(strings.TrimSpace(sha256Hex))
	if len(s) > 16 {
		s = s[:16]
	}
	var out []string
	for i := 0; i < len(s); i += 4 {
		end := min(i+4, len(s))
		out = append(out, s[i:end])
	}
	return strings.Join(out, "-")
}

// NormalizePairCode strips spaces and dashes from a 6-digit pairing code.
func NormalizePairCode(code string) string {
	var b strings.Builder
	for _, r := range code {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// FormatPairCode formats a 6-digit code as XXX-XXX.
func FormatPairCode(digits string) string {
	d := NormalizePairCode(digits)
	if len(d) != 6 {
		return d
	}
	return d[:3] + "-" + d[3:]
}

// ComputeSAS derives a 6-digit Short Authentication String bound to the server
// TLS certificate DER, the client ECDSA public key DER, and both pairing nonces.
func ComputeSAS(certDER, clientPubDER []byte, clientNonce, serverNonce string) string {
	h := sha256.New()
	h.Write([]byte("xbox-tail-pair-sas-v1\x00"))
	h.Write(certDER)
	h.Write([]byte{0})
	h.Write(clientPubDER)
	h.Write([]byte{0})
	h.Write([]byte(clientNonce))
	h.Write([]byte{0})
	h.Write([]byte(serverNonce))
	sum := h.Sum(nil)
	n := binary.BigEndian.Uint32(sum[:4]) % 1000000
	return fmt.Sprintf("%03d-%03d", n/1000, n%1000)
}

// ComputeServerProof binds the Xbox TLS certificate, client public key, and both
// nonces to the one-time pairing code displayed on the TV. A MITM presenting a
// different certificate or a rogue server without the TV code cannot forge it.
func ComputeServerProof(pairCode string, certDER, clientPubDER []byte, clientNonce, serverNonce string) string {
	mac := hmac.New(sha256.New, []byte(NormalizePairCode(pairCode)))
	mac.Write([]byte("xbox-tail-srv-v1\x00"))
	mac.Write(certDER)
	mac.Write([]byte{0})
	mac.Write(clientPubDER)
	mac.Write([]byte{0})
	mac.Write([]byte(clientNonce))
	mac.Write([]byte{0})
	mac.Write([]byte(serverNonce))
	return hex.EncodeToString(mac.Sum(nil))
}

// ComputeClientProof binds the pairing code, server certificate, client key,
// nonces, and pairID so Xbox authenticates the PC before showing approval UI.
func ComputeClientProof(pairCode string, certDER, clientPubDER []byte, clientNonce, serverNonce, pairID string) string {
	mac := hmac.New(sha256.New, []byte(NormalizePairCode(pairCode)))
	mac.Write([]byte("xbox-tail-cli-v1\x00"))
	mac.Write(certDER)
	mac.Write([]byte{0})
	mac.Write(clientPubDER)
	mac.Write([]byte{0})
	mac.Write([]byte(clientNonce))
	mac.Write([]byte{0})
	mac.Write([]byte(serverNonce))
	mac.Write([]byte{0})
	mac.Write([]byte(pairID))
	return hex.EncodeToString(mac.Sum(nil))
}

// ClientProofDigest returns the SHA-256 digest signed by the client's ECDSA private key.
func ClientProofDigest(certDER []byte, pairID, clientNonce, serverNonce string) [32]byte {
	h := sha256.New()
	h.Write([]byte("xbox-tail-cli-sig-v1\x00"))
	h.Write(certDER)
	h.Write([]byte{0})
	h.Write([]byte(pairID))
	h.Write([]byte{0})
	h.Write([]byte(clientNonce))
	h.Write([]byte{0})
	h.Write([]byte(serverNonce))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func sha256HexString(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func randomPairCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

func randomDeviceToken() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return DeviceTokenPrefix + base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

func parseClientPubKey(b64 string) (*ecdsa.PublicKey, []byte, error) {
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(der) == 0 || len(der) > 512 {
		return nil, nil, errors.New("некорректный открытый ключ клиента")
	}
	anyPub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, nil, errors.New("некорректный открытый ключ клиента")
	}
	pub, ok := anyPub.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, nil, errors.New("ожидался ECDSA P-256 открытый ключ клиента")
	}
	return pub, der, nil
}

// LoadOrCreateIdentity returns a persistent self-signed ECDSA P-256 TLS
// certificate when stateDir is non-empty, or an ephemeral certificate otherwise.
func LoadOrCreateIdentity(stateDir string) (tls.Certificate, error) {
	if stateDir != "" {
		cert, err := loadPersistedCert(stateDir)
		if err == nil {
			return cert, nil
		}
	}
	return generateIdentity(stateDir)
}

func loadPersistedCert(stateDir string) (tls.Certificate, error) {
	certPath := filepath.Join(stateDir, "lan-cert.pem")
	keyPath := filepath.Join(stateDir, "lan-key.pem")
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return tls.Certificate{}, err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, err
	}
	if len(cert.Certificate) == 0 {
		return tls.Certificate{}, errors.New("empty certificate")
	}
	parsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	if now.Before(parsed.NotBefore) || now.Add(30*24*time.Hour).After(parsed.NotAfter) {
		return tls.Certificate{}, errors.New("certificate expired or near expiry")
	}
	return cert, nil
}

func generateIdentity(stateDir string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, err
	}
	validity := 24 * time.Hour
	if stateDir != "" {
		validity = 5 * 365 * 24 * time.Hour
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(validity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	if stateDir != "" {
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			return tls.Certificate{}, err
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return tls.Certificate{}, err
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		if err := WriteFileAtomic(filepath.Join(stateDir, "lan-cert.pem"), certPEM, 0o600); err != nil {
			return tls.Certificate{}, err
		}
		if err := WriteFileAtomic(filepath.Join(stateDir, "lan-key.pem"), keyPEM, 0o600); err != nil {
			return tls.Certificate{}, err
		}
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// WriteFileAtomic writes data to path via a temp file with strict permissions.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return nil
}

// TrustStore manages persistent trusted PCs and on-demand mutually-authenticated pairing.
type TrustStore struct {
	mu              sync.Mutex
	stateDir        string
	certDER         []byte
	devices         []TrustedDevice
	windowOpen      bool
	pairCode        string
	windowExpiresAt time.Time
	failedAttempts  int
	pending         *pendingPair
	lastPairStart   time.Time
	nowFunc         func() time.Time
	onChange        func()
}

// NewTrustStore initializes a TrustStore backed by stateDir (optional in tests).
func NewTrustStore(stateDir string, certDER []byte) (*TrustStore, error) {
	ts := &TrustStore{
		stateDir: stateDir,
		certDER:  append([]byte(nil), certDER...),
		nowFunc:  time.Now,
	}
	if stateDir != "" {
		if err := ts.loadLocked(); err != nil {
			return nil, err
		}
	}
	return ts, nil
}

// SetNowFunc overrides time source for deterministic unit tests.
func (ts *TrustStore) SetNowFunc(fn func() time.Time) {
	ts.mu.Lock()
	ts.nowFunc = fn
	ts.mu.Unlock()
}

// SetOnChange registers a callback invoked when pairing or trust state changes.
func (ts *TrustStore) SetOnChange(fn func()) {
	ts.mu.Lock()
	ts.onChange = fn
	ts.mu.Unlock()
}

func (ts *TrustStore) notify() {
	ts.mu.Lock()
	fn := ts.onChange
	ts.mu.Unlock()
	if fn != nil {
		fn()
	}
}

func (ts *TrustStore) now() time.Time {
	if ts.nowFunc != nil {
		return ts.nowFunc()
	}
	return time.Now()
}

func (ts *TrustStore) trustedPath() string {
	return filepath.Join(ts.stateDir, "trusted.json")
}

func (ts *TrustStore) loadLocked() error {
	if ts.stateDir == "" {
		return nil
	}
	data, err := os.ReadFile(ts.trustedPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var tf trustedFile
	if err := json.Unmarshal(data, &tf); err != nil {
		return err
	}
	ts.devices = tf.Devices
	return nil
}

func (ts *TrustStore) saveLocked() error {
	if ts.stateDir == "" {
		return nil
	}
	data, err := json.MarshalIndent(trustedFile{Devices: ts.devices}, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(ts.trustedPath(), data, 0o600)
}

// CertSHA256 returns the full 64-char hex SHA-256 of the server TLS certificate.
func (ts *TrustStore) CertSHA256() string {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return CertSHA256Hex(ts.certDER)
}

func (ts *TrustStore) expireLocked() {
	now := ts.now()
	if ts.windowOpen && now.After(ts.windowExpiresAt) {
		ts.windowOpen = false
		ts.pairCode = ""
		ts.failedAttempts = 0
		if ts.pending != nil && (ts.pending.Status == "awaiting_proof" || ts.pending.Status == "pending") {
			ts.pending.Status = "expired"
		}
	}
	if ts.pending != nil && (ts.pending.Status == "awaiting_proof" || ts.pending.Status == "pending") && now.After(ts.pending.ExpiresAt) {
		ts.pending.Status = "expired"
	}
}

// OpenPairingWindow enables on-demand pairing for ttl (default PairWindowTTL)
// and generates a fresh 6-digit pairing code shown on the Xbox TV screen.
func (ts *TrustStore) OpenPairingWindow(ttl time.Duration) (code string, expiresAt time.Time, err error) {
	if ttl <= 0 || ttl > 5*time.Minute {
		ttl = PairWindowTTL
	}
	raw, err := randomPairCode()
	if err != nil {
		return "", time.Time{}, err
	}
	ts.mu.Lock()
	now := ts.now()
	ts.windowOpen = true
	ts.pairCode = raw
	ts.windowExpiresAt = now.Add(ttl)
	ts.failedAttempts = 0
	ts.pending = nil
	formatted := FormatPairCode(raw)
	exp := ts.windowExpiresAt
	ts.mu.Unlock()
	ts.notify()
	return formatted, exp, nil
}

// ClosePairingWindow immediately closes the pairing window and scrubs the code.
func (ts *TrustStore) ClosePairingWindow() {
	ts.mu.Lock()
	ts.windowOpen = false
	ts.pairCode = ""
	ts.failedAttempts = 0
	if ts.pending != nil && (ts.pending.Status == "awaiting_proof" || ts.pending.Status == "pending") {
		ts.pending.Status = "denied"
	}
	ts.mu.Unlock()
	ts.notify()
}

// PairingWindowState returns whether pairing is open, the TV code, remaining seconds,
// and any mutually verified pending PC request awaiting TV approval.
func (ts *TrustStore) PairingWindowState() (open bool, code string, remainingSec int, pending *PendingPairView) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	ts.expireLocked()
	now := ts.now()
	if ts.windowOpen {
		open = true
		code = FormatPairCode(ts.pairCode)
		rem := int(ts.windowExpiresAt.Sub(now).Seconds())
		if rem < 0 {
			rem = 0
		}
		remainingSec = rem
	}
	if ts.pending != nil && ts.pending.Status == "pending" {
		rem := int(ts.pending.ExpiresAt.Sub(now).Seconds())
		if rem < 0 {
			rem = 0
		}
		pending = &PendingPairView{
			ID:                ts.pending.ID,
			ClientName:        ts.pending.ClientName,
			ClientIP:          ts.pending.ClientIP,
			SAS:               ts.pending.SAS,
			ClientFingerprint: FormatFingerprint(ts.pending.ClientPubSHA256),
			RemainingSec:      rem,
		}
	}
	return open, code, remainingSec, pending
}

// SanitizeClientName validates and cleans a PC name for TV display.
func SanitizeClientName(name string) string {
	name = strings.TrimSpace(name)
	if !utf8.ValidString(name) {
		return "PC"
	}
	var b strings.Builder
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= MaxClientName {
			break
		}
	}
	cleaned := strings.TrimSpace(b.String())
	if cleaned == "" {
		return "PC"
	}
	return cleaned
}

var hexNonceRE = regexp.MustCompile(`^[0-9a-fA-F]{32,128}$`)

// StartPairing begins step 1 of mutual-auth pairing while the Xbox pairing window is open.
func (ts *TrustStore) StartPairing(clientName, clientIP, clientPubB64, clientNonce, pollSecret string) (pairID, serverNonce, serverProof, sas string, expiresSec int, err error) {
	if !hexNonceRE.MatchString(clientNonce) || !hexNonceRE.MatchString(pollSecret) {
		return "", "", "", "", 0, errors.New("некорректные параметры сопряжения")
	}
	clientPub, clientPubDER, err := parseClientPubKey(clientPubB64)
	if err != nil {
		return "", "", "", "", 0, err
	}
	cleanName := SanitizeClientName(clientName)

	ts.mu.Lock()
	ts.expireLocked()
	now := ts.now()
	if !ts.windowOpen || ts.pairCode == "" {
		ts.mu.Unlock()
		return "", "", "", "", 0, ErrPairingClosed
	}
	if ts.pending != nil && ts.pending.Status == "pending" {
		ts.mu.Unlock()
		return "", "", "", "", 0, ErrPairingBusy
	}
	if !ts.lastPairStart.IsZero() && now.Sub(ts.lastPairStart) < 500*time.Millisecond {
		ts.mu.Unlock()
		return "", "", "", "", 0, ErrPairingRateLimited
	}
	if len(ts.devices) >= MaxTrustedDevices {
		ts.mu.Unlock()
		return "", "", "", "", 0, ErrPairingLimit
	}
	pairID, err = randomHex(12)
	if err != nil {
		ts.mu.Unlock()
		return "", "", "", "", 0, err
	}
	serverNonce, err = randomHex(16)
	if err != nil {
		ts.mu.Unlock()
		return "", "", "", "", 0, err
	}
	sas = ComputeSAS(ts.certDER, clientPubDER, clientNonce, serverNonce)
	serverProof = ComputeServerProof(ts.pairCode, ts.certDER, clientPubDER, clientNonce, serverNonce)
	rem := int(ts.windowExpiresAt.Sub(now).Seconds())
	if rem < 1 {
		rem = 1
	}
	ts.lastPairStart = now
	ts.pending = &pendingPair{
		ID:              pairID,
		ClientName:      cleanName,
		ClientIP:        clientIP,
		ClientPubDER:    clientPubDER,
		ClientPub:       clientPub,
		ClientPubSHA256: CertSHA256Hex(clientPubDER),
		ClientNonce:     clientNonce,
		ServerNonce:     serverNonce,
		SAS:             sas,
		PollSecretHash:  sha256HexString(pollSecret),
		Status:          "awaiting_proof",
		CreatedAt:       now,
		ExpiresAt:       ts.windowExpiresAt,
	}
	ts.mu.Unlock()
	return pairID, serverNonce, serverProof, sas, rem, nil
}

// VerifyPairing validates step 2: the PC's HMAC proof (knowledge of TV pair_code
// bound to Xbox's TLS cert) AND ECDSA signature (possession of client_priv).
// Only after both pass does the confirmation prompt appear on the Xbox TV.
func (ts *TrustStore) VerifyPairing(pairID, pollSecret, clientProofHex, clientSigB64 string) error {
	ts.mu.Lock()
	ts.expireLocked()
	if !ts.windowOpen || ts.pairCode == "" {
		ts.mu.Unlock()
		return ErrPairingClosed
	}
	if ts.pending == nil || ts.pending.ID != pairID || ts.pending.Status != "awaiting_proof" {
		ts.mu.Unlock()
		return ErrPairingNotFound
	}
	if subtle.ConstantTimeCompare([]byte(sha256HexString(pollSecret)), []byte(ts.pending.PollSecretHash)) != 1 {
		ts.recordFailureLocked()
		ts.mu.Unlock()
		ts.notify()
		return ErrPairingProofFailed
	}
	wantProof := ComputeClientProof(ts.pairCode, ts.certDER, ts.pending.ClientPubDER, ts.pending.ClientNonce, ts.pending.ServerNonce, pairID)
	gotProof := strings.ToLower(strings.TrimSpace(clientProofHex))
	if len(gotProof) != len(wantProof) || subtle.ConstantTimeCompare([]byte(gotProof), []byte(wantProof)) != 1 {
		ts.recordFailureLocked()
		ts.mu.Unlock()
		ts.notify()
		return ErrPairingProofFailed
	}
	sigBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(clientSigB64))
	if err != nil || len(sigBytes) == 0 {
		ts.recordFailureLocked()
		ts.mu.Unlock()
		ts.notify()
		return ErrPairingProofFailed
	}
	digest := ClientProofDigest(ts.certDER, pairID, ts.pending.ClientNonce, ts.pending.ServerNonce)
	if !ecdsa.VerifyASN1(ts.pending.ClientPub, digest[:], sigBytes) {
		ts.recordFailureLocked()
		ts.mu.Unlock()
		ts.notify()
		return ErrPairingProofFailed
	}
	ts.pending.Status = "pending"
	ts.mu.Unlock()
	ts.notify()
	return nil
}

func (ts *TrustStore) recordFailureLocked() {
	ts.failedAttempts++
	ts.pending = nil
	if ts.failedAttempts >= MaxPairFailures {
		ts.windowOpen = false
		ts.pairCode = ""
		ts.failedAttempts = 0
	}
}

// ApprovePairing approves a mutually verified pairing request from Xbox TV UI.
func (ts *TrustStore) ApprovePairing(pairID string) (TrustedDevice, error) {
	ts.mu.Lock()
	ts.expireLocked()
	if ts.pending == nil || ts.pending.Status != "pending" {
		ts.mu.Unlock()
		return TrustedDevice{}, errors.New("нет подтверждённого запроса сопряжения")
	}
	if pairID != "" && ts.pending.ID != pairID {
		ts.mu.Unlock()
		return TrustedDevice{}, errors.New("идентификатор сопряжения устарел")
	}
	devID, err := randomHex(8)
	if err != nil {
		ts.mu.Unlock()
		return TrustedDevice{}, err
	}
	token, err := randomDeviceToken()
	if err != nil {
		ts.mu.Unlock()
		return TrustedDevice{}, err
	}
	now := ts.now().UTC()
	dev := TrustedDevice{
		ID:              "dev_" + devID,
		Name:            ts.pending.ClientName,
		IP:              ts.pending.ClientIP,
		TokenHash:       sha256HexString(token),
		ClientPubSHA256: ts.pending.ClientPubSHA256,
		PairedAt:        now,
		LastSeen:        now,
	}
	ts.devices = append(ts.devices, dev)
	if err := ts.saveLocked(); err != nil {
		ts.devices = ts.devices[:len(ts.devices)-1]
		ts.mu.Unlock()
		return TrustedDevice{}, err
	}
	ts.pending.Status = "approved"
	ts.pending.IssuedDeviceID = dev.ID
	ts.pending.IssuedToken = token
	// Close the pairing window immediately once a PC is approved.
	ts.windowOpen = false
	ts.pairCode = ""
	ts.failedAttempts = 0
	ts.mu.Unlock()
	ts.notify()
	return dev, nil
}

// RejectPairing denies the active pending pairing request from Xbox TV UI.
func (ts *TrustStore) RejectPairing(pairID string) error {
	ts.mu.Lock()
	ts.expireLocked()
	if ts.pending == nil || ts.pending.Status != "pending" {
		ts.mu.Unlock()
		return errors.New("нет активного запроса сопряжения")
	}
	if pairID != "" && ts.pending.ID != pairID {
		ts.mu.Unlock()
		return errors.New("идентификатор сопряжения устарел")
	}
	ts.pending.Status = "denied"
	ts.windowOpen = false
	ts.pairCode = ""
	ts.failedAttempts = 0
	ts.mu.Unlock()
	ts.notify()
	return nil
}

// PollPairing checks pairing status. On approval, returns the device token ONCE
// and immediately scrubs it from memory.
func (ts *TrustStore) PollPairing(pairID, pollSecret string) (status, deviceID, token string, err error) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	ts.expireLocked()
	if ts.pending == nil || ts.pending.ID != pairID {
		return "", "", "", ErrPairingNotFound
	}
	if subtle.ConstantTimeCompare([]byte(sha256HexString(pollSecret)), []byte(ts.pending.PollSecretHash)) != 1 {
		return "", "", "", ErrPairingProofFailed
	}
	switch ts.pending.Status {
	case "awaiting_proof":
		return "awaiting_proof", "", "", nil
	case "pending":
		return "pending", "", "", nil
	case "denied":
		ts.pending = nil
		return "denied", "", "", nil
	case "expired":
		ts.pending = nil
		return "expired", "", "", nil
	case "approved":
		devID := ts.pending.IssuedDeviceID
		tok := ts.pending.IssuedToken
		ts.pending.IssuedToken = ""
		ts.pending = nil
		return "approved", devID, tok, nil
	default:
		ts.pending = nil
		return "expired", "", "", nil
	}
}

// Authenticate validates an Authorization: Bearer <token> header against trusted devices.
func (ts *TrustStore) Authenticate(authHeader string) (clientName, deviceID string, ok bool) {
	const prefix = "Bearer "
	if !strings.HasPrefix(authHeader, prefix) {
		return "", "", false
	}
	token := authHeader[len(prefix):]
	if token == "" {
		return "", "", false
	}
	gotHash := sha256HexString(token)
	ts.mu.Lock()
	defer ts.mu.Unlock()
	for i := range ts.devices {
		if subtle.ConstantTimeCompare([]byte(gotHash), []byte(ts.devices[i].TokenHash)) == 1 {
			ts.devices[i].LastSeen = ts.now().UTC()
			_ = ts.saveLocked()
			return ts.devices[i].Name, ts.devices[i].ID, true
		}
	}
	return "", "", false
}

// TrustedCount returns how many trusted PCs are currently paired.
func (ts *TrustStore) TrustedCount() int {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return len(ts.devices)
}

// ListDevices returns all trusted PCs without secret hashes.
func (ts *TrustStore) ListDevices() []PublicDevice {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	out := make([]PublicDevice, 0, len(ts.devices))
	for _, d := range ts.devices {
		out = append(out, PublicDevice{
			ID:              d.ID,
			Name:            d.Name,
			IP:              d.IP,
			ClientPubSHA256: d.ClientPubSHA256,
			PairedAt:        d.PairedAt,
			LastSeen:        d.LastSeen,
		})
	}
	return out
}

// RevokeDevice removes a single trusted device by ID.
func (ts *TrustStore) RevokeDevice(deviceID string) (bool, error) {
	ts.mu.Lock()
	idx := -1
	for i, d := range ts.devices {
		if d.ID == deviceID {
			idx = i
			break
		}
	}
	if idx < 0 {
		ts.mu.Unlock()
		return false, nil
	}
	prev := append([]TrustedDevice(nil), ts.devices...)
	ts.devices = append(ts.devices[:idx], ts.devices[idx+1:]...)
	if err := ts.saveLocked(); err != nil {
		ts.devices = prev
		ts.mu.Unlock()
		return false, err
	}
	ts.mu.Unlock()
	ts.notify()
	return true, nil
}

// RevokeAll removes all trusted devices and closes any active pairing window.
func (ts *TrustStore) RevokeAll() (int, error) {
	ts.mu.Lock()
	count := len(ts.devices)
	prev := append([]TrustedDevice(nil), ts.devices...)
	ts.devices = nil
	ts.pending = nil
	ts.windowOpen = false
	ts.pairCode = ""
	ts.failedAttempts = 0
	if err := ts.saveLocked(); err != nil {
		ts.devices = prev
		ts.mu.Unlock()
		return 0, err
	}
	ts.mu.Unlock()
	ts.notify()
	return count, nil
}

var (
	deviceTokenRE    = regexp.MustCompile(`xtb1_[A-Za-z0-9_-]{16,}`)
	tailscaleKeyRE   = regexp.MustCompile(`tskey-(?:auth|client|api|k)-[A-Za-z0-9_-]{8,}`)
	bearerRE         = regexp.MustCompile(`(?i)Bearer\s+[A-Za-z0-9._~+/=-]{8,}`)
	clientSecretKVRE = regexp.MustCompile(`(?i)(client_secret|auth_key|access_token)\s*[:=]\s*["']?[^\s"'&,}]+["']?`)
)

// RedactSecrets scrubs device tokens, Tailscale keys/OAuth secrets, Bearer headers,
// and any explicit secret values from strings before logging or output.
func RedactSecrets(text string, explicit ...string) string {
	out := text
	for _, s := range explicit {
		s = strings.TrimSpace(s)
		if len(s) >= 6 {
			out = strings.ReplaceAll(out, s, "[REDACTED]")
		}
	}
	out = deviceTokenRE.ReplaceAllString(out, "[REDACTED]")
	out = tailscaleKeyRE.ReplaceAllString(out, "[REDACTED]")
	out = bearerRE.ReplaceAllString(out, "Bearer [REDACTED]")
	out = clientSecretKVRE.ReplaceAllString(out, "$1=[REDACTED]")
	return out
}
