package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"xbox-tail-browser/native/internal/lan"
)

type upFunc func(ctx context.Context, dir, authKey string) (*tsnet.Server, *ipnstate.Status, error)
type configureFunc func(ctx context.Context, s *tsnet.Server, address string, onStability func(stabilityEvent)) (*tunnel, *ipnstate.Status, error)
type refreshFunc func(s *tsnet.Server)

type tunnelManager struct {
	connectMu sync.Mutex
	mu        sync.Mutex

	stateDir   string
	server     *tsnet.Server
	tunnel     *tunnel
	generation int64

	registered bool
	savedExit  string
	status     lan.TailscaleStatus
	seq        atomic.Uint64

	// Cancel handles for in-flight startup retries and bounded network-return watcher.
	opMu         sync.Mutex
	opCancel     context.CancelFunc
	returnCancel context.CancelFunc

	// Hooks for deterministic tests (nil uses real tsnet).
	policy         startupPolicy
	stabilityCfg   stabilityConfig
	upFn           upFunc
	configureFn    configureFunc
	refreshFn      refreshFunc
	listExitsFn    func(ctx context.Context, s *tsnet.Server) ([]lan.ExitNodeInfo, error)
	disableAutoMon bool
}

func (m *tunnelManager) bumpSeq() {
	m.seq.Add(1)
}

func (m *tunnelManager) initStateDir(dir string) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stateDir == dir {
		return
	}
	m.stateDir = dir
	ps := loadPersistedState(dir)
	if ps.Registered {
		m.registered = true
	}
	if ps.ExitIP != "" && m.savedExit == "" {
		m.savedExit = ps.ExitIP
	}
	m.status.Registered = m.registered
	m.status.ExitIP = m.savedExit
	m.status.HasExit = m.savedExit != ""
	if m.status.State == "" {
		if m.registered {
			m.status.State = "disconnected"
		} else {
			m.status.State = "unregistered"
		}
	}
	m.status.UpdatedAt = time.Now().UTC()
	m.bumpSeq()
}

func (m *tunnelManager) cancelBackgroundOps() {
	m.opMu.Lock()
	if m.opCancel != nil {
		m.opCancel()
		m.opCancel = nil
	}
	if m.returnCancel != nil {
		m.returnCancel()
		m.returnCancel = nil
	}
	m.opMu.Unlock()
}

func (m *tunnelManager) startOpContext(parent context.Context) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	m.opMu.Lock()
	if m.opCancel != nil {
		m.opCancel()
	}
	if m.returnCancel != nil {
		m.returnCancel()
		m.returnCancel = nil
	}
	ctx, cancel := context.WithCancel(parent)
	m.opCancel = cancel
	m.opMu.Unlock()
	return ctx, func() {
		cancel()
		m.opMu.Lock()
		m.opCancel = nil
		m.opMu.Unlock()
	}
}

func (m *tunnelManager) setStatusLocked(fn func(*lan.TailscaleStatus)) {
	fn(&m.status)
	m.status.Registered = m.registered
	m.status.Generation = m.generation
	m.status.Message = lan.RedactSecrets(m.status.Message)
	m.status.Hint = lan.RedactSecrets(m.status.Hint)
	m.status.UpdatedAt = time.Now().UTC()
	m.bumpSeq()
}

func (m *tunnelManager) updateStatus(fn func(*lan.TailscaleStatus)) {
	m.mu.Lock()
	m.setStatusLocked(fn)
	m.mu.Unlock()
}

func (m *tunnelManager) Status() lan.TailscaleStatus {
	m.mu.Lock()
	st := m.status
	if st.State == "" {
		if m.registered {
			st.State = "disconnected"
		} else {
			st.State = "unregistered"
		}
	}
	st.Registered = m.registered
	st.Generation = m.generation
	if st.ExitIP == "" && m.savedExit != "" {
		st.ExitIP = m.savedExit
		st.HasExit = true
	}
	m.mu.Unlock()

	st.UIStage, st.WorkerStage, st.UIHeartbeatAt, st.FetchCount, st.FetchInflight, st.FetchLastStatus, st.FetchLastError = snapshotUIDiag()
	return st
}

// Serialize configuration changes, but reject queued calls immediately while
// the previous generation drains. EditPrefs changes routes for the whole server.
func (m *tunnelManager) switchTunnel(build func(replacing bool) (*tunnel, error)) (int64, error) {
	m.connectMu.Lock()
	defer m.connectMu.Unlock()
	return m.switchTunnelLocked(build)
}

func (m *tunnelManager) switchTunnelLocked(build func(replacing bool) (*tunnel, error)) (int64, error) {
	m.mu.Lock()
	old := m.tunnel
	m.tunnel = nil
	m.mu.Unlock()
	if old != nil {
		old.stop()
	}

	t, err := build(old != nil)
	if err != nil {
		return 0, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.generation++
	t.generation = m.generation
	m.tunnel = t
	return t.generation, nil
}

func (m *tunnelManager) callUp(ctx context.Context, dir, authKey string) (*tsnet.Server, *ipnstate.Status, error) {
	if m.upFn != nil {
		return m.upFn(ctx, dir, authKey)
	}
	s := &tsnet.Server{Dir: dir, Hostname: "xbox-browser", AuthKey: authKey}
	st, err := bringUpServer(ctx, s, authKey != "")
	if err != nil {
		_ = s.Close()
		return nil, nil, err
	}
	s.AuthKey = ""
	return s, st, nil
}

func (m *tunnelManager) callConfigure(ctx context.Context, s *tsnet.Server, address string, onStability func(stabilityEvent)) (*tunnel, *ipnstate.Status, error) {
	if m.configureFn != nil {
		return m.configureFn(ctx, s, address, onStability)
	}
	return configureWithStatus(ctx, s, address, onStability)
}

func (m *tunnelManager) callRefresh(s *tsnet.Server) {
	if m.refreshFn != nil {
		m.refreshFn(s)
		return
	}
	refreshNetwork(s)
}

// connectWithRetry performs bounded startup recovery (waiting up to 30s for
// network/exit/route), publishes the tunnel immediately upon the first success,
// and launches the background 30s stability monitor. It never spends another
// auth key after registration and never loops on auth/approval/invalid-IP errors.
func (m *tunnelManager) connectWithRetry(parent context.Context, dir, authKey, exitIP string) (int64, error) {
	m.initStateDir(dir)
	exitIP = strings.TrimSpace(exitIP)
	authKey = strings.TrimSpace(authKey)

	// Validate exit IP upfront before disrupting any running tunnel or spending a key.
	if exitIP != "" {
		if _, err := netip.ParseAddr(exitIP); err != nil {
			ce := newClassifiedError(lan.FailureInvalidExitNode, "Введите корректный Tailscale IP выходного узла", "", false)
			m.updateStatus(func(s *lan.TailscaleStatus) {
				s.FailureKind = ce.kind
				s.Message = ce.message
				s.Hint = ce.hint
			})
			return 0, ce
		}
	}

	opCtx, opDone := m.startOpContext(parent)
	defer opDone()

	m.connectMu.Lock()
	defer m.connectMu.Unlock()

	m.mu.Lock()
	old := m.tunnel
	m.tunnel = nil
	if dir != "" {
		m.stateDir = dir
	} else {
		dir = m.stateDir
	}
	alreadyRegistered := m.registered || m.server != nil
	if alreadyRegistered {
		// Never spend another auth key once the node is registered or awaiting approval.
		authKey = ""
		m.registered = true
	}
	m.savedExit = exitIP
	m.setStatusLocked(func(s *lan.TailscaleStatus) {
		s.State = "connecting"
		s.Connected = false
		s.ExitIP = exitIP
		s.HasExit = exitIP != ""
		s.ExitOnline = false
		s.RouteReady = false
		s.Stability = "idle"
		s.FailureKind = lan.FailureNone
		s.Message = "Подключение к Tailscale…"
		s.Hint = ""
		s.AutoRecovering = false
		s.RecoveryAttempt = 0
	})
	m.mu.Unlock()

	if old != nil {
		old.stop()
	}

	_ = savePersistedState(dir, persistedState{
		ExitIP:     exitIP,
		Registered: alreadyRegistered,
	})

	policy := m.policy.withDefaults()
	deadline := time.Now().Add(policy.budget)
	var lastErr *classifiedError
	attempt := 0

	for {
		if opCtx.Err() != nil {
			ce := newClassifiedError(lan.FailureCanceled, "Подключение Tailscale отменено", "", false)
			m.recordConnectFailure(ce, false)
			return 0, ce
		}
		attempt++
		remaining := time.Until(deadline)
		if remaining <= 0 && attempt > 1 {
			break
		}
		if remaining <= 0 {
			remaining = policy.attemptTimeout
		}

		// Wait cleanly for a local network interface when starting up without one.
		if m.server == nil && !policy.hasLocalNetwork() {
			lastErr = newClassifiedError(lan.FailureNetworkUnreachable, "Сеть Xbox недоступна, ожидаю появления подключения…", xboxNetworkSettingsHint, true)
			wait := backoffAt(policy.retryBackoffs, attempt-1)
			rem := time.Until(deadline)
			if rem <= 0 {
				break
			}
			if wait > rem {
				wait = rem
			}
			m.updateStatus(func(s *lan.TailscaleStatus) {
				s.State = "connecting"
				s.FailureKind = lastErr.kind
				s.RecoveryAttempt = attempt
				s.Message = formatRetryMessage(lastErr.kind, attempt, wait)
				s.Hint = xboxNetworkSettingsHint
			})
			if !sleepWithContext(opCtx, wait) {
				ce := newClassifiedError(lan.FailureCanceled, "Подключение Tailscale отменено", "", false)
				m.recordConnectFailure(ce, false)
				return 0, ce
			}
			continue
		}

		stepTimeout := min(policy.attemptTimeout, remaining)
		if stepTimeout < time.Second {
			stepTimeout = time.Second
		}
		stepCtx, stepCancel := context.WithTimeout(opCtx, stepTimeout)

		var upStatus *ipnstate.Status
		if m.server == nil {
			s, st, err := m.callUp(stepCtx, dir, authKey)
			if err != nil {
				stepCancel()
				ce := toClassified(err)
				if ce.registered {
					m.mu.Lock()
					m.registered = true
					m.mu.Unlock()
					authKey = ""
					_ = savePersistedState(dir, persistedState{ExitIP: exitIP, Registered: true})
				} else if ce.clearRegistration {
					m.mu.Lock()
					m.registered = false
					m.mu.Unlock()
					_ = savePersistedState(dir, persistedState{ExitIP: exitIP, Registered: false})
				}
				lastErr = ce
				if !ce.retryable {
					m.recordConnectFailure(ce, false)
					return 0, ce
				}
				if !m.waitNextStartupAttempt(opCtx, deadline, policy, attempt, ce) {
					if opCtx.Err() != nil {
						cce := newClassifiedError(lan.FailureCanceled, "Подключение Tailscale отменено", "", false)
						m.recordConnectFailure(cce, false)
						return 0, cce
					}
					break
				}
				continue
			}
			// Registration succeeded! Persist identity state and wipe authKey immediately
			// so a subsequent Exit Node or route error never consumes another auth key.
			authKey = ""
			m.mu.Lock()
			m.server = s
			m.registered = true
			m.mu.Unlock()
			_ = savePersistedState(dir, persistedState{ExitIP: exitIP, Registered: true})
			upStatus = st
		} else if attempt > 1 || old == nil {
			m.callRefresh(m.server)
		}

		// Configure Exit Node and route.
		var createdGen atomic.Int64
		onStability := func(ev stabilityEvent) {
			if g := createdGen.Load(); g != 0 {
				m.handleStabilityEvent(g, ev)
			}
		}
		t, cfgStatus, err := m.callConfigure(stepCtx, m.server, exitIP, onStability)
		stepCancel()
		if err != nil {
			ce := toClassified(err)
			if ce.clearRegistration {
				m.mu.Lock()
				oldSrv := m.server
				m.server = nil
				m.registered = false
				m.mu.Unlock()
				if oldSrv != nil {
					_ = oldSrv.Close()
				}
				_ = savePersistedState(dir, persistedState{ExitIP: exitIP, Registered: false})
			}
			lastErr = ce
			if !ce.retryable {
				m.recordConnectFailure(ce, false)
				return 0, ce
			}
			if !m.waitNextStartupAttempt(opCtx, deadline, policy, attempt, ce) {
				if opCtx.Err() != nil {
					cce := newClassifiedError(lan.FailureCanceled, "Подключение Tailscale отменено", "", false)
					m.recordConnectFailure(cce, false)
					return 0, cce
				}
				break
			}
			continue
		}

		// First success: publish tunnel immediately so browser can be used right away!
		if cfgStatus == nil {
			cfgStatus = upStatus
		}
		if t.recovery != nil && (m.stabilityCfg.duration > 0 || m.stabilityCfg.interval > 0) {
			t.recovery.stabilityCfg = m.stabilityCfg
		}
		m.mu.Lock()
		m.generation++
		gen := m.generation
		createdGen.Store(gen)
		t.generation = gen
		m.tunnel = t
		m.registered = true
		m.savedExit = exitIP
		var tsIPs []string
		var hostname, exitID string
		if cfgStatus != nil {
			for _, ip := range cfgStatus.TailscaleIPs {
				tsIPs = append(tsIPs, ip.String())
			}
			if cfgStatus.Self != nil {
				hostname = cfgStatus.Self.HostName
			}
			if cfgStatus.ExitNodeStatus != nil {
				exitID = string(cfgStatus.ExitNodeStatus.ID)
			}
		}
		m.setStatusLocked(func(s *lan.TailscaleStatus) {
			s.State = "connected"
			s.Connected = true
			s.HasExit = exitIP != ""
			s.ExitIP = exitIP
			s.ExitNodeID = exitID
			s.ExitOnline = exitIP != ""
			s.RouteReady = true
			s.TailscaleIPs = tsIPs
			s.Hostname = hostname
			s.Stability = "checking"
			s.FailureKind = lan.FailureNone
			s.Hint = ""
			s.AutoRecovering = false
			s.RecoveryAttempt = 0
			if exitIP != "" {
				s.Message = "Подключено через " + exitIP + ". Можно открывать сайты."
			} else {
				s.Message = "Подключено только к tailnet. Для YouTube укажите Exit Node."
			}
		})
		m.mu.Unlock()

		_ = savePersistedState(dir, persistedState{ExitIP: exitIP, Registered: true})

		// Start background 30s post-start stability verification without blocking browser usage.
		if t.recovery != nil && !m.disableAutoMon {
			rec := t.recovery
			go rec.runStabilityMonitor()
		}
		return gen, nil
	}

	if lastErr == nil {
		lastErr = newClassifiedError(lan.FailureNetworkUnreachable, "Не удалось подключиться к Tailscale за 30 с", xboxNetworkSettingsHint, true)
	}
	allowReturnWatcher := lastErr.retryable && m.isRegistered() && !m.disableAutoMon
	m.recordConnectFailure(lastErr, allowReturnWatcher)
	if allowReturnWatcher {
		m.startNetworkReturnWatcher(dir, exitIP)
	}
	return 0, lastErr
}

func (m *tunnelManager) isRegistered() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.registered || m.server != nil
}

func (m *tunnelManager) waitNextStartupAttempt(ctx context.Context, deadline time.Time, policy startupPolicy, attempt int, ce *classifiedError) bool {
	rem := time.Until(deadline)
	if rem <= 0 {
		return false
	}
	wait := backoffAt(policy.retryBackoffs, attempt-1)
	if wait > rem {
		wait = rem
	}
	m.updateStatus(func(s *lan.TailscaleStatus) {
		s.State = "connecting"
		s.FailureKind = ce.kind
		s.RecoveryAttempt = attempt
		s.Message = formatRetryMessage(ce.kind, attempt, wait)
		s.Hint = ce.hint
	})
	return sleepWithContext(ctx, wait)
}

func (m *tunnelManager) recordConnectFailure(ce *classifiedError, autoRecovering bool) {
	m.updateStatus(func(s *lan.TailscaleStatus) {
		s.Connected = false
		s.ExitOnline = false
		s.RouteReady = false
		s.Stability = "failed"
		s.FailureKind = ce.kind
		s.Message = ce.message
		s.Hint = ce.hint
		s.AutoRecovering = autoRecovering
		if autoRecovering {
			s.State = "reconnecting"
		} else {
			s.State = "error"
		}
	})
}

func (m *tunnelManager) handleStabilityEvent(gen int64, ev stabilityEvent) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tunnel == nil || m.tunnel.generation != gen {
		return
	}
	m.setStatusLocked(func(s *lan.TailscaleStatus) {
		s.Stability = ev.State
		s.ExitOnline = ev.ExitOnline
		s.RouteReady = ev.RouteReady
		s.RecoveryAttempt = ev.Attempt
		s.RecoveryMax = ev.MaxAttempts
		switch ev.State {
		case "stable":
			s.State = "connected"
			s.Connected = true
			s.FailureKind = lan.FailureNone
			s.Hint = ""
			if s.ExitIP != "" {
				s.Message = "Подключено через " + s.ExitIP + " (туннель стабилен)."
			} else {
				s.Message = "Подключено к tailnet (туннель стабилен)."
			}
		case "recovering":
			s.State = "reconnecting"
			s.FailureKind = ev.FailureKind
			s.Message = ev.Message
			s.Hint = ev.Hint
		case "failed", "degraded":
			s.State = "degraded"
			s.FailureKind = ev.FailureKind
			s.Message = ev.Message
			s.Hint = ev.Hint
		case "checking":
			s.State = "connected"
			s.FailureKind = lan.FailureNone
			if ev.Message != "" {
				s.Message = ev.Message
			}
		}
	})
}

// startNetworkReturnWatcher runs a bounded, cancellable background recovery loop
// after an initial 30s startup failure due to transient network outage (when the
// Xbox is already registered, so no auth key is ever touched).
func (m *tunnelManager) startNetworkReturnWatcher(dir, exitIP string) {
	policy := m.policy.withDefaults()
	m.opMu.Lock()
	if m.returnCancel != nil {
		m.returnCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.returnCancel = cancel
	m.opMu.Unlock()

	go func() {
		defer cancel()
		total := len(policy.returnBackoffs)
		for i, wait := range policy.returnBackoffs {
			m.updateStatus(func(s *lan.TailscaleStatus) {
				s.State = "reconnecting"
				s.AutoRecovering = true
				s.RecoveryAttempt = i + 1
				s.RecoveryMax = total
				s.Hint = xboxNetworkSettingsHint
			})
			if !sleepWithContext(ctx, wait) {
				return
			}
			if !policy.hasLocalNetwork() {
				continue
			}
			// Run a single quick reconnect attempt without replacing returnCancel until success.
			gen, err := m.tryBackgroundReconnect(ctx, dir, exitIP, policy.attemptTimeout)
			if err == nil && gen > 0 {
				return
			}
			ce := toClassified(err)
			if ce.clearRegistration {
				m.mu.Lock()
				m.registered = false
				m.mu.Unlock()
				_ = savePersistedState(dir, persistedState{ExitIP: exitIP, Registered: false})
			}
			if !ce.retryable {
				m.recordConnectFailure(ce, false)
				return
			}
		}
		m.updateStatus(func(s *lan.TailscaleStatus) {
			if !s.Connected {
				s.State = "error"
				s.AutoRecovering = false
				s.Message = "Автоматические попытки восстановления завершены. Сеть или Exit Node по-прежнему недоступны."
				s.Hint = xboxNetworkSettingsHint
			}
		})
	}()
}

func (m *tunnelManager) tryBackgroundReconnect(ctx context.Context, dir, exitIP string, timeout time.Duration) (int64, error) {
	m.connectMu.Lock()
	defer m.connectMu.Unlock()
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if m.tunnel != nil {
		return m.tunnel.generation, nil
	}
	stepCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var upStatus *ipnstate.Status
	if m.server == nil {
		s, st, err := m.callUp(stepCtx, dir, "")
		if err != nil {
			return 0, err
		}
		m.mu.Lock()
		m.server = s
		m.registered = true
		m.mu.Unlock()
		upStatus = st
	} else {
		m.callRefresh(m.server)
	}
	var createdGen atomic.Int64
	onStability := func(ev stabilityEvent) {
		if g := createdGen.Load(); g != 0 {
			m.handleStabilityEvent(g, ev)
		}
	}
	t, cfgStatus, err := m.callConfigure(stepCtx, m.server, exitIP, onStability)
	if err != nil {
		return 0, err
	}
	if cfgStatus == nil {
		cfgStatus = upStatus
	}
	if t.recovery != nil && (m.stabilityCfg.duration > 0 || m.stabilityCfg.interval > 0) {
		t.recovery.stabilityCfg = m.stabilityCfg
	}
	m.mu.Lock()
	m.generation++
	gen := m.generation
	createdGen.Store(gen)
	t.generation = gen
	m.tunnel = t
	var tsIPs []string
	if cfgStatus != nil {
		for _, ip := range cfgStatus.TailscaleIPs {
			tsIPs = append(tsIPs, ip.String())
		}
	}
	m.setStatusLocked(func(s *lan.TailscaleStatus) {
		s.State = "connected"
		s.Connected = true
		s.HasExit = exitIP != ""
		s.ExitIP = exitIP
		s.ExitOnline = exitIP != ""
		s.RouteReady = true
		s.TailscaleIPs = tsIPs
		s.Stability = "checking"
		s.FailureKind = lan.FailureNone
		s.AutoRecovering = false
		s.Hint = ""
		if exitIP != "" {
			s.Message = "Подключено через " + exitIP + " после возвращения сети."
		} else {
			s.Message = "Подключено к tailnet после возвращения сети."
		}
	})
	m.mu.Unlock()
	if t.recovery != nil && !m.disableAutoMon {
		go t.recovery.runStabilityMonitor()
	}
	return gen, nil
}

func backoffAt(list []time.Duration, idx int) time.Duration {
	if len(list) == 0 {
		return 2 * time.Second
	}
	if idx < 0 {
		return list[0]
	}
	if idx >= len(list) {
		return list[len(list)-1]
	}
	return list[idx]
}

func toClassified(err error) *classifiedError {
	if err == nil {
		return nil
	}
	var ce *classifiedError
	if errors.As(err, &ce) {
		return ce
	}
	if errors.Is(err, context.Canceled) {
		return newClassifiedError(lan.FailureCanceled, "Подключение Tailscale отменено", "", false)
	}
	return classifyBackendError(err, "", false)
}

func (m *tunnelManager) fetch(r request) (reply, error) {
	m.mu.Lock()
	t := m.tunnel
	if t == nil {
		m.mu.Unlock()
		return reply{}, errors.New("Tailscale не подключён")
	}
	if r.Generation == 0 || t.generation != r.Generation {
		m.mu.Unlock()
		return reply{}, errTunnelChanged
	}
	t.inflight.Add(1)
	m.mu.Unlock()
	defer t.inflight.Done()
	return t.fetch(r)
}

func (m *tunnelManager) repair(now time.Time) error {
	m.mu.Lock()
	t := m.tunnel
	if t == nil {
		m.mu.Unlock()
		return errors.New("Сначала подключите Tailscale")
	}
	t.inflight.Add(1)
	m.mu.Unlock()
	defer t.inflight.Done()
	_, err := t.recovery.repair(now, true)
	return err
}

// Reconnect works BOTH before the first successful connection AND after a drop.
// It cancels any sleeping backoff, preserves existing tabs when repairing an
// active tunnel, and NEVER consumes a new auth key.
func (m *tunnelManager) Reconnect(ctx context.Context) (lan.TailscaleStatus, error) {
	m.cancelBackgroundOps()

	m.mu.Lock()
	t := m.tunnel
	dir := m.stateDir
	savedExit := m.savedExit
	registered := m.registered || m.server != nil
	if t != nil {
		t.inflight.Add(1)
	}
	m.mu.Unlock()

	if t != nil {
		m.updateStatus(func(s *lan.TailscaleStatus) {
			s.State = "reconnecting"
			s.Message = "Восстанавливаю соединение Tailscale…"
		})
		_, err := t.recovery.repair(time.Now(), true)
		t.inflight.Done()
		if err == nil {
			m.updateStatus(func(s *lan.TailscaleStatus) {
				s.State = "connected"
				s.Connected = true
				s.ExitOnline = s.HasExit
				s.RouteReady = true
				s.FailureKind = lan.FailureNone
				s.Hint = ""
				if s.HasExit {
					s.Message = "Exit Node отвечает (" + s.ExitIP + "). Если страница не загрузилась, нажмите «Открыть»."
				} else {
					s.Message = "Соединения Tailscale обновлены."
				}
			})
			return m.Status(), nil
		}
		// If simple in-place repair did not restore Exit Node/route, fall through
		// to full re-configure using the existing tsnet identity (no auth key!).
	}

	if !registered {
		ce := newClassifiedError(
			lan.FailureRegistrationRequired,
			"Tailscale ещё не зарегистрирован",
			registrationHint,
			false,
		)
		m.recordConnectFailure(ce, false)
		return m.Status(), ce
	}

	_, err := m.connectWithRetry(ctx, dir, "", savedExit)
	return m.Status(), err
}

// Setup implements lan.Controller.Setup for PC-driven configuration over LAN TLS.
func (m *tunnelManager) Setup(ctx context.Context, req lan.SetupRequest) (lan.TailscaleStatus, error) {
	m.mu.Lock()
	dir := m.stateDir
	savedExit := m.savedExit
	registered := m.registered || m.server != nil
	m.mu.Unlock()

	exitIP := strings.TrimSpace(req.ExitIP)
	if req.ClearExit {
		exitIP = ""
	} else if exitIP == "" && savedExit != "" && req.AuthKey == "" {
		exitIP = savedExit
	}

	authKey := strings.TrimSpace(req.AuthKey)
	if registered {
		// Never spend a new auth key when the node is already registered.
		authKey = ""
	}
	if !registered && authKey == "" {
		ce := newClassifiedError(
			lan.FailureRegistrationRequired,
			"Требуется одноразовый auth key для первой регистрации Xbox в Tailscale",
			registrationHint,
			false,
		)
		m.recordConnectFailure(ce, false)
		return m.Status(), ce
	}

	_, err := m.connectWithRetry(ctx, dir, authKey, exitIP)
	return m.Status(), err
}

// ListExitNodes implements lan.Controller.ListExitNodes.
func (m *tunnelManager) ListExitNodes(ctx context.Context) ([]lan.ExitNodeInfo, string, error) {
	m.mu.Lock()
	s := m.server
	activeExit := m.savedExit
	listFn := m.listExitsFn
	m.mu.Unlock()

	if listFn != nil {
		nodes, err := listFn(ctx, s)
		return nodes, activeExit, err
	}
	if s == nil {
		return nil, activeExit, &lan.CodedError{
			HTTPStatus: http.StatusServiceUnavailable,
			Code:       lan.FailureNetworkUnreachable,
			Message:    "Tailscale на Xbox ещё не запущен — список узлов от Xbox недоступен",
			Hint:       "Используйте локальный список (`xbox-tail exit-node list --source local`) или выполните `xbox-tail reconnect`.",
		}
	}
	lc, err := s.LocalClient()
	if err != nil {
		return nil, activeExit, classifyBackendError(err, "", false)
	}
	st, err := lc.Status(ctx)
	if err != nil {
		return nil, activeExit, classifyBackendError(err, "", false)
	}
	nodes := extractExitNodes(st, activeExit)
	return nodes, activeExit, nil
}

// SetExitNode implements lan.Controller.SetExitNode.
func (m *tunnelManager) SetExitNode(ctx context.Context, exitIP string) (lan.TailscaleStatus, error) {
	exitIP = strings.TrimSpace(exitIP)
	if exitIP != "" {
		if _, err := netip.ParseAddr(exitIP); err != nil {
			ce := newClassifiedError(lan.FailureInvalidExitNode, "Введите корректный Tailscale IP выходного узла", "", false)
			return m.Status(), ce
		}
	}
	m.mu.Lock()
	dir := m.stateDir
	registered := m.registered || m.server != nil
	m.savedExit = exitIP
	m.mu.Unlock()
	_ = savePersistedState(dir, persistedState{ExitIP: exitIP, Registered: registered})

	if !registered {
		ce := newClassifiedError(
			lan.FailureRegistrationRequired,
			"Exit Node сохранён, но Tailscale ещё не зарегистрирован",
			"Выполните xbox-tail setup для регистрации Xbox в Tailscale.",
			false,
		)
		m.updateStatus(func(s *lan.TailscaleStatus) {
			s.ExitIP = exitIP
			s.HasExit = exitIP != ""
			s.FailureKind = ce.kind
			s.Message = ce.message
			s.Hint = ce.hint
		})
		return m.Status(), ce
	}
	_, err := m.connectWithRetry(ctx, dir, "", exitIP)
	return m.Status(), err
}

func extractExitNodes(st *ipnstate.Status, activeIP string) []lan.ExitNodeInfo {
	if st == nil {
		return nil
	}
	var out []lan.ExitNodeInfo
	for _, p := range st.Peer {
		if p == nil || !p.ExitNodeOption {
			continue
		}
		var ips []string
		primary := ""
		for _, ip := range p.TailscaleIPs {
			s := ip.String()
			ips = append(ips, s)
			if primary == "" || (ip.Is4() && !strings.Contains(primary, ".")) {
				primary = s
			}
		}
		if primary == "" {
			continue
		}
		active := activeIP != "" && slices.Contains(ips, activeIP)
		out = append(out, lan.ExitNodeInfo{
			ID:           string(p.ID),
			Hostname:     p.HostName,
			DNSName:      strings.TrimSuffix(p.DNSName, "."),
			IP:           primary,
			TailscaleIPs: ips,
			Online:       p.Online,
			Active:       active,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Online != out[j].Online {
			return out[i].Online
		}
		if out[i].Hostname != out[j].Hostname {
			return out[i].Hostname < out[j].Hostname
		}
		return out[i].IP < out[j].IP
	})
	return out
}

type tunnel struct {
	generation      int64
	private, public *http.Client
	recovery        *recovery
	ctx             context.Context
	cancel          context.CancelFunc
	inflight        sync.WaitGroup
	dials           sync.RWMutex
}

func (t *tunnel) context() context.Context {
	if t.ctx != nil {
		return t.ctx
	}
	return context.Background()
}

func (t *tunnel) stop() {
	if t.cancel != nil {
		t.cancel()
	}
	if t.recovery != nil {
		t.recovery.stop()
	}
	t.closeIdle()
	t.inflight.Wait()
	// net/http may detach an in-progress dial from the request context.
	// Drain those dials before the next generation changes tsnet routes.
	t.dials.Lock()
	defer t.dials.Unlock()
	t.closeIdle()
}

func exitPrefs(id tailcfg.StableNodeID) *ipn.MaskedPrefs {
	return &ipn.MaskedPrefs{
		Prefs:         ipn.Prefs{ExitNodeID: id, RouteAll: false},
		ExitNodeIDSet: true,
		ExitNodeIPSet: true,
		RouteAllSet:   true,
	}
}

func findExit(st *ipnstate.Status, address string) (tailcfg.StableNodeID, error) {
	if address == "" {
		return "", nil
	}
	ip, err := netip.ParseAddr(address)
	if err != nil {
		return "", newClassifiedError(lan.FailureInvalidExitNode, "Введите Tailscale IP выходного узла", "", false)
	}
	for _, p := range st.Peer {
		if slices.Contains(p.TailscaleIPs, ip) && p.ExitNodeOption && p.Online && p.ID != "" {
			return p.ID, nil
		}
	}
	return "", newClassifiedError(
		lan.FailureExitNodeUnavailable,
		"Exit Node недоступен. Проверьте IP, статус и разрешение в Tailscale",
		"Проверьте, что выходной узел включён и одобрен в Tailscale, или выберите другой узел через xbox-tail exit-node.",
		true,
	)
}

func configure(ctx context.Context, s *tsnet.Server, address string) (*tunnel, error) {
	t, _, err := configureWithStatus(ctx, s, address, nil)
	return t, err
}

func configureWithStatus(ctx context.Context, s *tsnet.Server, address string, onStability func(stabilityEvent)) (*tunnel, *ipnstate.Status, error) {
	lc, err := s.LocalClient()
	if err != nil {
		return nil, nil, classifyBackendError(err, "", false)
	}
	st, err := lc.Status(ctx)
	if err != nil {
		return nil, nil, classifyBackendError(err, "", false)
	}
	id, err := findExit(st, address)
	if err != nil {
		return nil, nil, err
	}
	_, err = lc.EditPrefs(ctx, exitPrefs(id))
	if err != nil {
		return nil, nil, classifyBackendError(err, st.BackendState, false)
	}
	tunCtx, cancel := context.WithCancel(context.Background())
	t := &tunnel{ctx: tunCtx, cancel: cancel}
	t.private = t.clientFor(s, true)
	var finalStatus *ipnstate.Status = st
	if id != "" {
		// EditPrefs returns before the default route is necessarily installed.
		d := s.Sys().Dialer.Get()
		for {
			status, err := lc.StatusWithoutPeers(ctx)
			if err != nil {
				cancel()
				return nil, nil, classifyBackendError(err, "", false)
			}
			exit := status.ExitNodeStatus
			if exit != nil && exit.ID == id && exit.Online && d.UseNetstackForIP(netip.MustParseAddr("1.1.1.1")) {
				finalStatus = status
				break
			}
			select {
			case <-ctx.Done():
				cancel()
				if errors.Is(ctx.Err(), context.Canceled) {
					return nil, nil, newClassifiedError(lan.FailureCanceled, "Подключение Tailscale отменено", "", false)
				}
				return nil, nil, newClassifiedError(
					lan.FailureRouteUnavailable,
					"Маршрут через Exit Node не появился",
					xboxNetworkSettingsHint,
					true,
				)
			case <-time.After(250 * time.Millisecond):
			}
		}
		t.public = t.clientFor(s, false)
	}
	exitIP, _ := netip.ParseAddr(address) // findExit validated non-empty addresses.
	t.recovery = newRecovery(s, t, id, exitIP, onStability)
	return t, finalStatus, nil
}

func allowedIP(ip netip.Addr, private bool) bool {
	ip = ip.Unmap()
	if private {
		return tsaddr.IsTailscaleIP(ip)
	}
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !tsaddr.IsTailscaleIP(ip)
}

var errNoRoute = errors.New("Нет разрешённого маршрута Tailscale")

func dialCandidates(ctx context.Context, ips []netip.Addr, port uint16, private bool,
	routed func(netip.Addr) bool, dial func(context.Context, netip.AddrPort) (net.Conn, error)) (net.Conn, error) {
	lastErr := errNoRoute
	for _, ip := range ips {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ip = ip.Unmap()
		if !allowedIP(ip, private) || !routed(ip) {
			continue
		}
		attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
		conn, err := dial(attempt, netip.AddrPortFrom(ip, port))
		cancel()
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

type dialFunc func(context.Context, string, string) (net.Conn, error)

func (t *tunnel) bindDial(dial dialFunc) dialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		t.dials.RLock()
		defer t.dials.RUnlock()
		if t.context().Err() != nil {
			return nil, errTunnelChanged
		}
		ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		stop := context.AfterFunc(t.context(), cancel)
		defer stop()
		conn, err := dial(ctx, network, addr)
		if t.context().Err() != nil {
			if conn != nil {
				conn.Close()
			}
			return nil, errTunnelChanged
		}
		return conn, err
	}
}

func (t *tunnel) clientFor(s *tsnet.Server, private bool) *http.Client {
	c := s.HTTPClient()
	c.Timeout = 45 * time.Second
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	d := s.Sys().Dialer.Get()
	// Server.Dial can use the host network for unadvertised destinations.
	// Use only the tsnet userspace TCP stack, even if routes disappear.
	c.Transport.(*http.Transport).DialContext = t.bindDial(func(ctx context.Context, network, addr string) (net.Conn, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		host, service, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		port, err := strconv.ParseUint(service, 10, 16)
		if err != nil {
			return nil, err
		}
		ips, err := s.LookupIP(ctx, "ip"+strings.TrimPrefix(network, "tcp"), host)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				return nil, err
			}
			return nil, &net.DNSError{Name: host, Err: err.Error()}
		}
		return dialCandidates(ctx, ips, uint16(port), private, d.UseNetstackForIP, d.NetstackDialTCP)
	})
	return c
}

type request struct {
	Method, URL string
	Headers     map[string]string
	Body        []byte
	Private     bool
	Generation  int64
}

type reply struct {
	Status  int
	Headers http.Header
	Body    []byte `json:"-"`
	Error   string `json:",omitempty"`
}

const (
	maxResponse = 16 << 20
	chunkSize   = 2 << 20
)

// WebView2 requires the whole response before completing its deferral.
// Bound open ranges, preserving explicit media segments that fit in memory.
func videoRange(value string) string {
	start, end, ok := strings.Cut(strings.TrimPrefix(value, "bytes="), "-")
	if !ok || !strings.HasPrefix(value, "bytes=") {
		return value
	}
	first, err := strconv.ParseUint(start, 10, 63)
	if err != nil {
		return value
	}
	last := first + chunkSize - 1
	if end != "" {
		n, err := strconv.ParseUint(end, 10, 63)
		if err != nil || n < first+maxResponse {
			return value
		}
	}
	return fmt.Sprintf("bytes=%d-%d", first, last)
}

// fetchErrorCode returns a privacy-safe category code (no hostnames or URLs)
// for LAN status diagnostics.
func fetchErrorCode(err error) string {
	if err == nil {
		return ""
	}
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var timeout net.Error
	msg := err.Error()
	switch {
	case errors.Is(err, errTunnelChanged):
		return "tunnel_changed"
	case errors.Is(err, errNoRoute):
		return "no_route"
	case errors.Is(err, errTooLarge):
		return "too_large"
	case errors.Is(err, errUnavailable):
		return "exit_unavailable"
	case errors.As(err, &dns), strings.HasPrefix(msg, "Ошибка DNS"):
		return "dns_error"
	case errors.As(err, &cert), strings.HasPrefix(msg, "Ошибка проверки сертификата TLS"):
		return "tls_error"
	case (errors.As(err, &timeout) && timeout.Timeout()), strings.HasPrefix(msg, "Истекло время ожидания"):
		return "timeout"
	case strings.Contains(msg, "Tailscale не подключён"):
		return "not_connected"
	case strings.Contains(msg, "укажите Exit Node"):
		return "no_exit_node"
	case strings.Contains(msg, "Недопустимый HTTP-запрос"):
		return "invalid_request"
	default:
		return "connection_error"
	}
}

// Never expose raw transport errors, which may contain a signed URL.
func connectionError(host string, err error) error {
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var timeout net.Error
	reason := "Ошибка соединения"
	switch {
	case errors.Is(err, errNoRoute):
		return errNoRoute
	case errors.As(err, &dns):
		reason = "Ошибка DNS"
	case errors.As(err, &cert):
		reason = "Ошибка проверки сертификата TLS"
	case errors.As(err, &timeout) && timeout.Timeout():
		reason = "Истекло время ожидания"
	}
	return fmt.Errorf("%s (%s через Tailscale)", reason, host)
}

func (t *tunnel) fetch(r request) (reply, error) {
	if t.context().Err() != nil {
		return reply{}, errTunnelChanged
	}
	client := t.public
	if r.Private {
		client = t.private
	}
	if client == nil {
		return reply{}, errors.New("Для интернета через Tailscale укажите Exit Node")
	}
	var body io.Reader
	if len(r.Body) > 0 {
		body = bytes.NewReader(r.Body)
	}
	req, err := http.NewRequestWithContext(t.context(), r.Method, r.URL, body)
	if err != nil || req.URL.User != nil || req.URL.Hostname() == "" ||
		(req.URL.Scheme != "https" && req.URL.Scheme != "http") || req.Method == "CONNECT" {
		return reply{}, errors.New("Недопустимый HTTP-запрос")
	}
	for k, v := range r.Headers {
		switch http.CanonicalHeaderKey(k) {
		case "Host", "Content-Length", "Connection", "Transfer-Encoding", "Proxy-Authorization", "Accept-Encoding":
			continue
		case "Range":
			v = videoRange(v)
		}
		req.Header.Set(k, v)
	}
	started := time.Now()
	out, err := readResponse(client, req)
	if t.context().Err() != nil {
		return reply{}, errTunnelChanged
	}
	if err != nil && !r.Private && t.recovery != nil && canRetry(req, err) {
		retry, failure := t.recovery.repair(started, false)
		if failure != nil {
			return reply{}, failure
		}
		if retry {
			if t.context().Err() != nil {
				return reply{}, errTunnelChanged
			}
			out, err = readResponse(client, req.Clone(req.Context()))
			if t.context().Err() != nil {
				return reply{}, errTunnelChanged
			}
		}
	}
	if err != nil {
		if errors.Is(err, errTooLarge) {
			return reply{}, err
		}
		return reply{}, connectionError(req.URL.Hostname(), err)
	}
	return out, nil
}

var errTooLarge = errors.New("Ответ больше 16 МиБ. Сервер должен поддерживать загрузку частями")

func readResponse(client *http.Client, req *http.Request) (reply, error) {
	res, err := client.Do(req)
	if err != nil {
		return reply{}, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil {
		return reply{}, err
	}
	if len(body) > maxResponse {
		return reply{}, errTooLarge
	}
	res.Header.Del("Alt-Svc")
	res.Header.Del("Connection")
	res.Header.Del("Transfer-Encoding")
	return reply{Status: res.StatusCode, Headers: res.Header, Body: body}, nil
}
