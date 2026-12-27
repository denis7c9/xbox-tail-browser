package main

/*
#include <stdlib.h>
*/
import "C"
import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"time"
	"unsafe"

	"xbox-tail-browser/native/internal/lan"
)

var (
	node = &tunnelManager{}

	lanMu          sync.Mutex
	lanServer      *lan.Server
	lanErrMsg      string
	lanAddrsCached []string
	lanAddrsAt     time.Time

	uiDiagMu      sync.Mutex
	uiStage       string
	workerStage   string
	uiHeartbeatAt time.Time
	fetchCount    int64
	fetchInflight int64
	fetchLastCode int
	fetchLastErr  string
)

//export ConnectV3
func ConnectV3(dir, key, exitIP *C.char, generation *C.longlong) *C.char {
	dirStr := ""
	if dir != nil {
		dirStr = C.GoString(dir)
	}
	keyStr := ""
	if key != nil {
		keyStr = C.GoString(key)
	}
	exitStr := ""
	if exitIP != nil {
		exitStr = C.GoString(exitIP)
	}
	gen, err := node.connectWithRetry(context.Background(), dirStr, keyStr, exitStr)
	*generation = C.longlong(gen)
	if err != nil {
		return C.CString(lan.RedactSecrets(err.Error(), keyStr))
	}
	return C.CString("")
}

//export RepairTunnel
func RepairTunnel() *C.char {
	_, err := node.Reconnect(context.Background())
	if err != nil {
		return C.CString(lan.RedactSecrets(err.Error()))
	}
	return C.CString("")
}

//export StartLAN
func StartLAN(stateDir, port *C.char) *C.char {
	dirStr := ""
	if stateDir != nil {
		dirStr = strings.TrimSpace(C.GoString(stateDir))
	}
	portStr := lan.DefaultPort
	if port != nil {
		if p := strings.TrimSpace(C.GoString(port)); p != "" {
			portStr = p
		}
	}
	node.initStateDir(dirStr)

	lanMu.Lock()
	defer lanMu.Unlock()
	if lanServer != nil {
		return C.CString("")
	}
	srv, err := lan.StartServer(":"+portStr, dirStr, node, node.bumpSeq)
	if err != nil {
		lanErrMsg = lan.RedactSecrets(err.Error())
		node.bumpSeq()
		return C.CString(lanErrMsg)
	}
	lanServer = srv
	lanErrMsg = ""
	node.bumpSeq()
	return C.CString("")
}

//export StateSeq
func StateSeq() C.ulonglong {
	return C.ulonglong(node.seq.Load())
}

//export StateSnapshot
func StateSnapshot() *C.char {
	snap := buildSnapshot()
	b, err := json.Marshal(snap)
	if err != nil {
		return C.CString("{}")
	}
	return C.CString(string(b))
}

func cachedLANAddresses() []string {
	lanMu.Lock()
	if !lanAddrsAt.IsZero() && time.Since(lanAddrsAt) < 5*time.Second {
		out := append([]string(nil), lanAddrsCached...)
		lanMu.Unlock()
		return out
	}
	lanMu.Unlock()

	addrs := lan.LocalPrivateIPv4s()
	lanMu.Lock()
	lanAddrsCached = append([]string(nil), addrs...)
	lanAddrsAt = time.Now()
	lanMu.Unlock()
	return addrs
}

func snapshotUIDiag() (uiSt, workerSt string, hb time.Time, count, inflight int64, lastCode int, lastErr string) {
	uiDiagMu.Lock()
	defer uiDiagMu.Unlock()
	return uiStage, workerStage, uiHeartbeatAt, fetchCount, fetchInflight, fetchLastCode, fetchLastErr
}

//export RecordUIHeartbeat
func RecordUIHeartbeat() {
	uiDiagMu.Lock()
	uiHeartbeatAt = time.Now().UTC()
	uiDiagMu.Unlock()
}

//export SetUIStage
func SetUIStage(stage *C.char) {
	s := ""
	if stage != nil {
		s = strings.TrimSpace(C.GoString(stage))
	}
	if s == "" {
		return
	}
	uiDiagMu.Lock()
	uiStage = lan.RedactSecrets(s)
	uiDiagMu.Unlock()
}

//export SetWorkerStage
func SetWorkerStage(stage *C.char) {
	s := ""
	if stage != nil {
		s = strings.TrimSpace(C.GoString(stage))
	}
	if s == "" {
		return
	}
	uiDiagMu.Lock()
	workerStage = lan.RedactSecrets(s)
	uiDiagMu.Unlock()
}

func buildSnapshot() lan.Snapshot {
	snap := lan.Snapshot{
		Seq:          node.seq.Load(),
		LANAddresses: cachedLANAddresses(),
		Tailscale:    node.Status(),
	}
	lanMu.Lock()
	srv := lanServer
	errMsg := lanErrMsg
	lanMu.Unlock()

	if srv != nil {
		snap.LANReady = true
		snap.LANPort = srv.Port
		snap.CertFingerprint = lan.FormatFingerprint(srv.Trust.CertSHA256())
		snap.TrustedCount = srv.Trust.TrustedCount()
		open, code, rem, pending := srv.Trust.PairingWindowState()
		snap.PairingOpen = open
		snap.PairingCode = code
		snap.PairingRemainingSec = rem
		snap.PendingPair = pending
	} else if errMsg != "" {
		snap.LANError = errMsg
	}
	return snap
}

//export OpenPairing
func OpenPairing(ttlSeconds C.int) *C.char {
	lanMu.Lock()
	srv := lanServer
	lanMu.Unlock()
	if srv == nil {
		return C.CString("LAN-сервер управления не запущен")
	}
	ttl := time.Duration(ttlSeconds) * time.Second
	if _, _, err := srv.Trust.OpenPairingWindow(ttl); err != nil {
		return C.CString(lan.RedactSecrets(err.Error()))
	}
	return C.CString("")
}

//export ClosePairing
func ClosePairing() {
	lanMu.Lock()
	srv := lanServer
	lanMu.Unlock()
	if srv != nil {
		srv.Trust.ClosePairingWindow()
	}
}

//export ApprovePairing
func ApprovePairing(pairID *C.char) C.int {
	lanMu.Lock()
	srv := lanServer
	lanMu.Unlock()
	if srv == nil {
		return 0
	}
	id := ""
	if pairID != nil {
		id = C.GoString(pairID)
	}
	if _, err := srv.Trust.ApprovePairing(id); err != nil {
		return 0
	}
	return 1
}

//export RejectPairing
func RejectPairing(pairID *C.char) C.int {
	lanMu.Lock()
	srv := lanServer
	lanMu.Unlock()
	if srv == nil {
		return 0
	}
	id := ""
	if pairID != nil {
		id = C.GoString(pairID)
	}
	if err := srv.Trust.RejectPairing(id); err != nil {
		return 0
	}
	return 1
}

//export RevokeAllTrusted
func RevokeAllTrusted() C.int {
	lanMu.Lock()
	srv := lanServer
	lanMu.Unlock()
	if srv == nil {
		return -1
	}
	n, err := srv.Trust.RevokeAll()
	if err != nil {
		return -1
	}
	return C.int(n)
}

// Return metadata separately. Video chunks must never pass through base64
// or a UTF-16 string. The caller owns both allocations and calls Release.
//
//export FetchV2
func FetchV2(data *C.char, body *unsafe.Pointer, length *C.int) *C.char {
	*body, *length = nil, 0
	uiDiagMu.Lock()
	fetchCount++
	fetchInflight++
	uiDiagMu.Unlock()
	defer func() {
		uiDiagMu.Lock()
		fetchInflight--
		uiDiagMu.Unlock()
	}()

	var r request
	var out reply
	err := json.Unmarshal([]byte(C.GoString(data)), &r)
	if err == nil {
		out, err = node.fetch(r)
	}
	if err != nil {
		safeErr := lan.RedactSecrets(err.Error())
		out = reply{Error: safeErr}
		uiDiagMu.Lock()
		fetchLastCode = 0
		fetchLastErr = fetchErrorCode(err)
		uiDiagMu.Unlock()
	} else {
		uiDiagMu.Lock()
		fetchLastCode = out.Status
		fetchLastErr = ""
		uiDiagMu.Unlock()
		if len(out.Body) > 0 {
			*body, *length = C.CBytes(out.Body), C.int(len(out.Body))
		}
	}
	b, _ := json.Marshal(out)
	return C.CString(string(b))
}

//export Release
func Release(p unsafe.Pointer) { C.free(p) }
func main()                    {}
