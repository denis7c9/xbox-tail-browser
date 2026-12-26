package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"xbox-tail-browser/native/internal/lan"
)

var (
	errUnavailable   = errors.New("Exit Node не отвечает. Проверьте узел и сеть Xbox. Если нет интернета, переподключите Wi-Fi в настройках консоли")
	errTunnelChanged = errors.New("Подключение Tailscale изменилось")
)

const (
	defaultStabilityDuration    = 30 * time.Second
	defaultStabilityInterval    = 3 * time.Second
	defaultStabilityRecheckWait = 500 * time.Millisecond
	defaultStabilityResetWait   = 2 * time.Second
	defaultStabilityMaxResets   = 2
	defaultStabilityMaxCycles   = 2
)

// healthResult captures the outcome of an Exit Node + route health check.
// A single ping alone is never treated as proof of public internet reachability.
type healthResult struct {
	OK          bool
	ExitOnline  bool
	RouteReady  bool
	FailureKind string
	Message     string
}

type stabilityConfig struct {
	duration    time.Duration
	interval    time.Duration
	recheckWait time.Duration
	resetWait   time.Duration
	maxResets   int
	maxCycles   int
}

func (c stabilityConfig) withDefaults() stabilityConfig {
	if c.duration <= 0 {
		c.duration = defaultStabilityDuration
	}
	if c.interval <= 0 {
		c.interval = defaultStabilityInterval
	}
	if c.recheckWait <= 0 {
		c.recheckWait = defaultStabilityRecheckWait
	}
	if c.resetWait <= 0 {
		c.resetWait = defaultStabilityResetWait
	}
	if c.maxResets <= 0 {
		c.maxResets = defaultStabilityMaxResets
	}
	if c.maxCycles <= 0 {
		c.maxCycles = defaultStabilityMaxCycles
	}
	return c
}

type stabilityEvent struct {
	State       string // "checking", "stable", "recovering", "degraded", "failed"
	FailureKind string
	ExitOnline  bool
	RouteReady  bool
	Attempt     int
	MaxAttempts int
	Message     string
	Hint        string
}

// One recovery coordinator per tunnel. Concurrent video requests and the
// post-start stability monitor serialize on mu so they never run parallel
// reset cycles against the same tunnel.
type recovery struct {
	mu           sync.Mutex
	ctx          context.Context
	nextCheck    time.Time
	recovered    time.Time
	lastErr      error
	stopped      bool
	probe        func(context.Context) bool
	healthCheck  func(context.Context) healthResult
	reset        func()
	stabilityCfg stabilityConfig
	onStability  func(stabilityEvent)
}

func refreshNetwork(s *tsnet.Server) {
	if s == nil {
		return
	}
	sys := s.Sys()
	sys.NetMon.Get().Poll()
	sock := sys.MagicSock.Get()
	sock.Rebind()
	sock.ReSTUN("browser-network-recovery")
}

func newRecovery(s *tsnet.Server, t *tunnel, exitID tailcfg.StableNodeID, exit netip.Addr, onStability func(stabilityEvent)) *recovery {
	r := &recovery{
		ctx:         t.context(),
		onStability: onStability,
		reset: func() {
			t.closeIdle()
			refreshNetwork(s)
		},
	}
	if exit.IsValid() {
		r.probe = func(ctx context.Context) bool {
			return checkTunnelHealth(ctx, s, exitID, exit).OK
		}
		r.healthCheck = func(ctx context.Context) healthResult {
			return checkTunnelHealth(ctx, s, exitID, exit)
		}
	} else {
		r.healthCheck = func(ctx context.Context) healthResult {
			return checkPrivateHealth(ctx, s)
		}
	}
	return r
}

// checkTunnelHealth verifies BackendState == Running, ExitNodeStatus matches and
// is online, the userspace netstack route to public IPs is active, AND the Exit
// Node responds to a disco ping. Ping alone is not enough if the route is gone.
func checkTunnelHealth(ctx context.Context, s *tsnet.Server, exitID tailcfg.StableNodeID, exit netip.Addr) healthResult {
	lc, err := s.LocalClient()
	if err != nil {
		return healthResult{FailureKind: lan.FailureNetworkUnreachable, Message: "Локальный клиент Tailscale недоступен"}
	}
	st, err := lc.StatusWithoutPeers(ctx)
	if err != nil {
		return healthResult{FailureKind: lan.FailureNetworkUnreachable, Message: "Tailscale не отвечает"}
	}
	if st.BackendState != "Running" || len(st.TailscaleIPs) == 0 {
		return healthResult{FailureKind: lan.FailureNetworkUnreachable, Message: "Туннель Tailscale не активен"}
	}
	d := s.Sys().Dialer.Get()
	routeReady := d.UseNetstackForIP(netip.MustParseAddr("1.1.1.1"))
	exitOnline := st.ExitNodeStatus != nil &&
		(exitID == "" || st.ExitNodeStatus.ID == exitID) &&
		st.ExitNodeStatus.Online
	if !exitOnline {
		return healthResult{
			ExitOnline:  false,
			RouteReady:  routeReady,
			FailureKind: lan.FailureExitNodeUnavailable,
			Message:     "Exit Node недоступен",
		}
	}
	if !routeReady {
		return healthResult{
			ExitOnline:  true,
			RouteReady:  false,
			FailureKind: lan.FailureRouteUnavailable,
			Message:     "Маршрут через Exit Node отсутствует",
		}
	}
	res, err := lc.Ping(ctx, exit, tailcfg.PingDisco)
	if err != nil || res == nil || res.Err != "" {
		return healthResult{
			ExitOnline:  false,
			RouteReady:  routeReady,
			FailureKind: lan.FailureExitNodeUnavailable,
			Message:     "Exit Node не отвечает на проверку связи",
		}
	}
	return healthResult{OK: true, ExitOnline: true, RouteReady: true}
}

func checkPrivateHealth(ctx context.Context, s *tsnet.Server) healthResult {
	lc, err := s.LocalClient()
	if err != nil {
		return healthResult{FailureKind: lan.FailureNetworkUnreachable, Message: "Локальный клиент Tailscale недоступен"}
	}
	st, err := lc.StatusWithoutPeers(ctx)
	if err != nil {
		return healthResult{FailureKind: lan.FailureNetworkUnreachable, Message: "Tailscale не отвечает"}
	}
	if st.BackendState != "Running" || len(st.TailscaleIPs) == 0 {
		return healthResult{FailureKind: lan.FailureNetworkUnreachable, Message: "Туннель Tailscale не активен"}
	}
	return healthResult{OK: true, ExitOnline: false, RouteReady: true}
}

func (t *tunnel) closeIdle() {
	if t.private != nil {
		t.private.CloseIdleConnections()
	}
	if t.public != nil {
		t.public.CloseIdleConnections()
	}
}

func (r *recovery) context() context.Context {
	if r.ctx != nil {
		return r.ctx
	}
	return context.Background()
}

func (r *recovery) isStopped() bool {
	return r.stopped || r.context().Err() != nil
}

func (r *recovery) isStoppedSafe() bool {
	if r.context().Err() != nil {
		return true
	}
	r.mu.Lock()
	stopped := r.stopped
	r.mu.Unlock()
	return stopped
}

func (r *recovery) stop() {
	r.mu.Lock()
	r.stopped = true
	r.mu.Unlock()
}

func (r *recovery) sleep(d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-r.context().Done():
		return false
	case <-timer.C:
		return true
	}
}

func (r *recovery) checkHealthLocked() healthResult {
	ctx, cancel := context.WithTimeout(r.context(), 2*time.Second)
	defer cancel()
	if r.healthCheck != nil {
		return r.healthCheck(ctx)
	}
	if r.probe != nil {
		ok := r.probe(ctx)
		if ok {
			return healthResult{OK: true, ExitOnline: true, RouteReady: true}
		}
		return healthResult{FailureKind: lan.FailureExitNodeUnavailable, Message: errUnavailable.Error()}
	}
	return healthResult{OK: true, RouteReady: true}
}

func (r *recovery) reachable() bool {
	return r.checkHealthLocked().OK
}

func (r *recovery) emitStability(ev stabilityEvent) {
	if r.onStability != nil {
		r.onStability(ev)
	}
}

// Retry reads interrupted by a confirmed outage once the peer responds again.
// A manual reset also works without an exit node, with no external probes.
func (r *recovery) repair(started time.Time, manual bool) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.isStopped() {
		return false, errTunnelChanged
	}
	if !manual {
		if r.probe == nil && r.healthCheck == nil {
			return false, nil
		}
		if time.Now().Before(r.nextCheck) {
			return r.recovered.After(started) && r.lastErr == nil, r.lastErr
		}
		if r.reachable() {
			if r.isStopped() {
				return false, errTunnelChanged
			}
			r.nextCheck, r.lastErr = time.Now().Add(3*time.Second), nil
			return r.recovered.After(started), nil
		}
		if r.isStopped() || !r.sleep(500*time.Millisecond) {
			return false, errTunnelChanged
		}
		if r.reachable() {
			if r.isStopped() {
				return false, errTunnelChanged
			}
			r.recovered, r.lastErr = time.Now(), nil
			r.nextCheck = r.recovered.Add(3 * time.Second)
			return true, nil
		}
	}
	for attempt := 0; attempt < 2; attempt++ {
		if r.isStopped() {
			return false, errTunnelChanged
		}
		if r.reset != nil {
			r.reset()
		}
		if r.probe != nil || r.healthCheck != nil {
			if !r.sleep(2 * time.Second) {
				return false, errTunnelChanged
			}
			hr := r.checkHealthLocked()
			if !hr.OK {
				if r.isStopped() {
					return false, errTunnelChanged
				}
				continue
			}
		}
		if r.isStopped() {
			return false, errTunnelChanged
		}
		r.recovered, r.lastErr = time.Now(), nil
		r.nextCheck = r.recovered.Add(30 * time.Second)
		return true, nil
	}
	if r.isStopped() {
		return false, errTunnelChanged
	}
	r.nextCheck, r.lastErr = time.Now().Add(30*time.Second), errUnavailable
	return false, errUnavailable
}

// runStabilityMonitor verifies tunnel stability in the background right after
// startup without blocking browser usage:
//   - Checks every 3s for 30s including a final check at the end of the 30s window.
//   - On a single failure, re-checks after 0.5s before treating it as an outage.
//   - On a confirmed outage, performs up to 2 tsnet connection refreshes with a 2s
//     pause after each, checking both Exit Node availability and route readiness.
//   - After a successful recovery, restarts the 30s stability verification,
//     bounded by an overall recovery cycle limit.
//   - Shares r.mu with repair() so it never runs a parallel reset cycle, and exits
//     immediately when the tunnel context is canceled.
func (r *recovery) runStabilityMonitor() bool {
	cfg := r.stabilityCfg.withDefaults()
	cycles := 0

	r.emitStability(stabilityEvent{
		State:      "checking",
		ExitOnline: true,
		RouteReady: true,
		Message:    "Туннель запущен, проверяю стабильность соединения…",
	})

	for {
		windowStart := time.Now()
		windowEnd := windowStart.Add(cfg.duration)

		for {
			if r.isStoppedSafe() {
				return false
			}
			now := time.Now()
			remaining := windowEnd.Sub(now)
			if remaining <= 0 {
				break
			}
			wait := cfg.interval
			isFinal := false
			if remaining <= wait {
				wait = remaining
				isFinal = true
			}
			if !r.sleep(wait) {
				return false
			}

			ok, recovered, hr := r.stabilityStep(cfg, cycles)
			if r.isStoppedSafe() {
				return false
			}
			if recovered {
				cycles++
				if cycles > cfg.maxCycles {
					r.emitStability(stabilityEvent{
						State:       "failed",
						FailureKind: fallbackFailureKind(hr.FailureKind),
						ExitOnline:  hr.ExitOnline,
						RouteReady:  hr.RouteReady,
						Attempt:     cycles,
						MaxAttempts: cfg.maxCycles,
						Message:     "Превышен предел автоматических восстановлений туннеля",
						Hint:        xboxNetworkSettingsHint,
					})
					return false
				}
				r.emitStability(stabilityEvent{
					State:       "checking",
					ExitOnline:  true,
					RouteReady:  true,
					Attempt:     cycles,
					MaxAttempts: cfg.maxCycles,
					Message:     "Соединение восстановлено, повторная проверка стабильности…",
				})
				// Restart a fresh 30s stability window after recovery.
				windowStart = time.Now()
				windowEnd = windowStart.Add(cfg.duration)
				continue
			}
			if !ok {
				r.emitStability(stabilityEvent{
					State:       "failed",
					FailureKind: fallbackFailureKind(hr.FailureKind),
					ExitOnline:  hr.ExitOnline,
					RouteReady:  hr.RouteReady,
					Attempt:     cycles + 1,
					MaxAttempts: cfg.maxCycles,
					Message:     nonEmpty(hr.Message, errUnavailable.Error()),
					Hint:        xboxNetworkSettingsHint,
				})
				return false
			}
			if isFinal {
				r.emitStability(stabilityEvent{
					State:      "stable",
					ExitOnline: hr.ExitOnline,
					RouteReady: hr.RouteReady,
					Message:    "Туннель стабилен (маршрут и Exit Node отвечают)",
				})
				return true
			}
		}

		// Explicit final check when loop exited right at windowEnd.
		ok, recovered, hr := r.stabilityStep(cfg, cycles)
		if r.isStoppedSafe() {
			return false
		}
		if recovered {
			cycles++
			if cycles > cfg.maxCycles {
				r.emitStability(stabilityEvent{
					State:       "failed",
					FailureKind: fallbackFailureKind(hr.FailureKind),
					ExitOnline:  hr.ExitOnline,
					RouteReady:  hr.RouteReady,
					Attempt:     cycles,
					MaxAttempts: cfg.maxCycles,
					Message:     "Превышен предел автоматических восстановлений туннеля",
					Hint:        xboxNetworkSettingsHint,
				})
				return false
			}
			continue
		}
		if !ok {
			r.emitStability(stabilityEvent{
				State:       "failed",
				FailureKind: fallbackFailureKind(hr.FailureKind),
				ExitOnline:  hr.ExitOnline,
				RouteReady:  hr.RouteReady,
				Attempt:     cycles + 1,
				MaxAttempts: cfg.maxCycles,
				Message:     nonEmpty(hr.Message, errUnavailable.Error()),
				Hint:        xboxNetworkSettingsHint,
			})
			return false
		}
		r.emitStability(stabilityEvent{
			State:      "stable",
			ExitOnline: hr.ExitOnline,
			RouteReady: hr.RouteReady,
			Message:    "Туннель стабилен (маршрут и Exit Node отвечают)",
		})
		return true
	}
}

func (r *recovery) stabilityStep(cfg stabilityConfig, cyclesDone int) (healthy bool, recovered bool, last healthResult) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.isStopped() {
		return false, false, healthResult{FailureKind: lan.FailureCanceled}
	}
	hr := r.checkHealthLocked()
	if hr.OK {
		r.lastErr = nil
		return true, false, hr
	}
	if r.isStopped() || !r.sleep(cfg.recheckWait) {
		return false, false, healthResult{FailureKind: lan.FailureCanceled}
	}
	hr = r.checkHealthLocked()
	if hr.OK {
		// Single transient failure resolved within 0.5s: do not reset tsnet.
		r.lastErr = nil
		return true, false, hr
	}
	// Confirmed outage. Enforce overall cycle limit before performing more resets.
	if cyclesDone >= cfg.maxCycles {
		r.lastErr = errUnavailable
		r.nextCheck = time.Now().Add(30 * time.Second)
		return false, false, hr
	}
	r.emitStability(stabilityEvent{
		State:       "recovering",
		FailureKind: fallbackFailureKind(hr.FailureKind),
		ExitOnline:  hr.ExitOnline,
		RouteReady:  hr.RouteReady,
		Attempt:     cyclesDone + 1,
		MaxAttempts: cfg.maxCycles,
		Message:     "Обрыв туннеля подтверждён, обновляю соединения Tailscale…",
	})
	for attempt := 0; attempt < cfg.maxResets; attempt++ {
		if r.isStopped() {
			return false, false, healthResult{FailureKind: lan.FailureCanceled}
		}
		if r.reset != nil {
			r.reset()
		}
		if !r.sleep(cfg.resetWait) {
			return false, false, healthResult{FailureKind: lan.FailureCanceled}
		}
		hr = r.checkHealthLocked()
		if hr.OK {
			r.recovered, r.lastErr = time.Now(), nil
			r.nextCheck = r.recovered.Add(30 * time.Second)
			return true, true, hr
		}
	}
	r.lastErr = errUnavailable
	r.nextCheck = time.Now().Add(30 * time.Second)
	return false, false, hr
}

func fallbackFailureKind(kind string) string {
	if kind != "" {
		return kind
	}
	return lan.FailureExitNodeUnavailable
}

func nonEmpty(v, fallback string) string {
	if v != "" {
		return v
	}
	return fallback
}

func canRetry(req *http.Request, err error) bool {
	if (req.Method != http.MethodGet && req.Method != http.MethodHead) || req.ContentLength != 0 {
		return false
	}
	var cert *tls.CertificateVerificationError
	var dns *net.DNSError
	var op *net.OpError
	var timeout net.Error
	if errors.As(err, &cert) || errors.Is(err, context.Canceled) {
		return false
	}
	return errors.As(err, &op) || errors.As(err, &dns) || errors.Is(err, errNoRoute) || errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) || (errors.As(err, &timeout) && timeout.Timeout())
}
