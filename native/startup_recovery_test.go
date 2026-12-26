package main

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"
	"xbox-tail-browser/native/internal/lan"
)

func testHealthyTunnel() *tunnel {
	ctx, cancel := context.WithCancel(context.Background())
	return &tunnel{ctx: ctx, cancel: cancel}
}

func TestStartupWaitsForNetworkAndAllowsImmediateBrowserUse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		var upCalls, cfgCalls atomic.Int32
		var networkUp atomic.Bool

		m := &tunnelManager{
			disableAutoMon: true,
			policy: startupPolicy{
				budget:          30 * time.Second,
				attemptTimeout:  5 * time.Second,
				retryBackoffs:   []time.Duration{2 * time.Second, 3 * time.Second, 5 * time.Second},
				hasLocalNetwork: func() bool { return networkUp.Load() },
			},
			upFn: func(ctx context.Context, _ string, key string) (*tsnet.Server, *ipnstate.Status, error) {
				n := upCalls.Add(1)
				if n == 1 {
					return nil, nil, newClassifiedError(lan.FailureNetworkUnreachable, "control unreachable", xboxNetworkSettingsHint, true)
				}
				return &tsnet.Server{}, &ipnstate.Status{
					TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")},
				}, nil
			},
			configureFn: func(ctx context.Context, s *tsnet.Server, address string, onStability func(stabilityEvent)) (*tunnel, *ipnstate.Status, error) {
				cfgCalls.Add(1)
				return testHealthyTunnel(), &ipnstate.Status{
					TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")},
				}, nil
			},
			refreshFn: func(*tsnet.Server) {},
		}

		// Local network comes up 2 seconds after startup begins.
		go func() {
			time.Sleep(2 * time.Second)
			networkUp.Store(true)
		}()

		start := time.Now()
		gen, err := m.connectWithRetry(context.Background(), dir, "tskey-auth-kOneTimeKey123456", "100.72.33.44")
		elapsed := time.Since(start)
		if err != nil || gen != 1 {
			t.Fatalf("startup failed: gen=%d err=%v", gen, err)
		}
		if elapsed >= 30*time.Second {
			t.Fatalf("startup should return immediately after first success, took %v", elapsed)
		}
		if upCalls.Load() != 2 || cfgCalls.Load() != 1 {
			t.Fatalf("unexpected calls: up=%d cfg=%d", upCalls.Load(), cfgCalls.Load())
		}
		st := m.Status()
		if !st.Connected || !st.Registered || st.ExitIP != "100.72.33.44" {
			t.Fatalf("unexpected status: %+v", st)
		}
		// Persisted state file must record registration and exit IP, NEVER auth key.
		raw, rerr := os.ReadFile(filepath.Join(dir, persistedStateFile))
		if rerr != nil {
			t.Fatalf("read persisted state: %v", rerr)
		}
		if string(raw) == "" || len(raw) < 10 {
			t.Fatal("persisted state empty")
		}
		if strings.Contains(string(raw), "tskey-auth-kOneTimeKey123456") {
			t.Fatal("auth key persisted to disk")
		}
	})
}

func TestStartupDoesNotLoopOnAuthErrorOrApprovalPending(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// 1. Invalid auth key -> 1 attempt only, NO retry loop!
		var authAttempts atomic.Int32
		m := &tunnelManager{
			disableAutoMon: true,
			policy: startupPolicy{
				budget:          30 * time.Second,
				attemptTimeout:  5 * time.Second,
				hasLocalNetwork: func() bool { return true },
			},
			upFn: func(ctx context.Context, _, _ string) (*tsnet.Server, *ipnstate.Status, error) {
				authAttempts.Add(1)
				return nil, nil, classifyBackendError(errors.New("invalid key"), "NeedsLogin", true)
			},
		}
		start := time.Now()
		if _, err := m.connectWithRetry(context.Background(), t.TempDir(), "tskey-auth-kBadKey123456", "100.72.33.44"); err == nil {
			t.Fatal("expected auth failure")
		}
		if authAttempts.Load() != 1 || time.Since(start) > time.Second {
			t.Fatalf("auth failure looped: attempts=%d elapsed=%v", authAttempts.Load(), time.Since(start))
		}
		if m.Status().FailureKind != lan.FailureAuthFailed || m.Status().AutoRecovering {
			t.Fatalf("unexpected status on auth failure: %+v", m.Status())
		}

		// 2. Approval pending (NeedsMachineAuth) -> stops immediately, marks registered,
		// so subsequent Reconnect does NOT require or spend another auth key!
		var approvalAttempts atomic.Int32
		var seenKeys []string
		m2 := &tunnelManager{
			disableAutoMon: true,
			policy: startupPolicy{
				budget:          30 * time.Second,
				attemptTimeout:  5 * time.Second,
				hasLocalNetwork: func() bool { return true },
			},
			upFn: func(ctx context.Context, _, key string) (*tsnet.Server, *ipnstate.Status, error) {
				seenKeys = append(seenKeys, key)
				if approvalAttempts.Add(1) == 1 {
					return nil, nil, classifyBackendError(nil, "NeedsMachineAuth", true)
				}
				return &tsnet.Server{}, &ipnstate.Status{
					TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")},
				}, nil
			},
			configureFn: func(ctx context.Context, s *tsnet.Server, address string, _ func(stabilityEvent)) (*tunnel, *ipnstate.Status, error) {
				return testHealthyTunnel(), nil, nil
			},
		}
		dir := t.TempDir()
		if _, err := m2.connectWithRetry(context.Background(), dir, "tskey-auth-kOneTime123456", "100.72.33.44"); err == nil {
			t.Fatal("expected approval_pending error")
		}
		if approvalAttempts.Load() != 1 || m2.Status().FailureKind != lan.FailureApprovalPending || !m2.Status().Registered {
			t.Fatalf("unexpected approval pending state: attempts=%d status=%+v", approvalAttempts.Load(), m2.Status())
		}
		// After admin approves machine, Reconnect succeeds with empty auth key.
		st, err := m2.Reconnect(context.Background())
		if err != nil || !st.Connected {
			t.Fatalf("Reconnect after approval failed: err=%v status=%+v", err, st)
		}
		if len(seenKeys) != 2 || seenKeys[0] != "tskey-auth-kOneTime123456" || seenKeys[1] != "" {
			t.Fatalf("expected second upFn call to have empty auth key, got %v", seenKeys)
		}
	})
}

func TestNoExtraAuthKeySpentOnPostRegistrationExitOrRouteFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var upCalls, cfgCalls, refreshCalls atomic.Int32
		m := &tunnelManager{
			disableAutoMon: true,
			policy: startupPolicy{
				budget:          30 * time.Second,
				attemptTimeout:  5 * time.Second,
				retryBackoffs:   []time.Duration{2 * time.Second, 2 * time.Second},
				hasLocalNetwork: func() bool { return true },
			},
			upFn: func(ctx context.Context, _, key string) (*tsnet.Server, *ipnstate.Status, error) {
				upCalls.Add(1)
				return &tsnet.Server{}, &ipnstate.Status{
					TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")},
				}, nil
			},
			configureFn: func(ctx context.Context, s *tsnet.Server, address string, _ func(stabilityEvent)) (*tunnel, *ipnstate.Status, error) {
				n := cfgCalls.Add(1)
				if n == 1 {
					return nil, nil, newClassifiedError(lan.FailureExitNodeUnavailable, "Exit Node offline", "", true)
				}
				if n == 2 {
					return nil, nil, newClassifiedError(lan.FailureRouteUnavailable, "Маршрут не появился", "", true)
				}
				return testHealthyTunnel(), nil, nil
			},
			refreshFn: func(*tsnet.Server) { refreshCalls.Add(1) },
		}

		gen, err := m.connectWithRetry(context.Background(), t.TempDir(), "tskey-auth-kSingleUse123456", "100.72.33.44")
		if err != nil || gen != 1 {
			t.Fatalf("expected recovery without spending extra key: gen=%d err=%v", gen, err)
		}
		if upCalls.Load() != 1 {
			t.Fatalf("upFn called %d times, want 1 (must not re-register after Up succeeded)", upCalls.Load())
		}
		if cfgCalls.Load() != 3 || refreshCalls.Load() < 2 {
			t.Fatalf("unexpected configure/refresh counts: cfg=%d refresh=%d", cfgCalls.Load(), refreshCalls.Load())
		}
	})
}

func TestReconnectWorksBeforeFirstConnectAndCancelsBackgroundWatcher(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		// Simulate persisted registered node starting offline.
		if err := savePersistedState(dir, persistedState{ExitIP: "100.72.33.44", Registered: true}); err != nil {
			t.Fatal(err)
		}
		var online atomic.Bool
		var upCalls atomic.Int32
		m := &tunnelManager{
			policy: startupPolicy{
				budget:          6 * time.Second,
				attemptTimeout:  2 * time.Second,
				retryBackoffs:   []time.Duration{2 * time.Second, 2 * time.Second},
				returnBackoffs:  []time.Duration{20 * time.Second, 20 * time.Second},
				hasLocalNetwork: func() bool { return online.Load() },
			},
			stabilityCfg: stabilityConfig{
				duration: 6 * time.Second,
				interval: 3 * time.Second,
			},
			upFn: func(ctx context.Context, _, key string) (*tsnet.Server, *ipnstate.Status, error) {
				upCalls.Add(1)
				if key != "" {
					t.Errorf("reconnect must not require/pass auth key, got %q", key)
				}
				if !online.Load() {
					return nil, nil, newClassifiedError(lan.FailureNetworkUnreachable, "offline", xboxNetworkSettingsHint, true)
				}
				return &tsnet.Server{}, &ipnstate.Status{
					TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")},
				}, nil
			},
			configureFn: func(ctx context.Context, s *tsnet.Server, address string, onStability func(stabilityEvent)) (*tunnel, *ipnstate.Status, error) {
				tun := testHealthyTunnel()
				tun.recovery = &recovery{
					ctx:         tun.ctx,
					onStability: onStability,
					healthCheck: func(context.Context) healthResult {
						return healthResult{OK: true, ExitOnline: true, RouteReady: true}
					},
					reset: func() {},
				}
				return tun, nil, nil
			},
		}

		// Initial startup fails because Xbox has no network yet -> !connected, AutoRecovering=true.
		if _, err := m.connectWithRetry(context.Background(), dir, "", "100.72.33.44"); err == nil {
			t.Fatal("expected initial offline startup failure")
		}
		st := m.Status()
		if st.Connected || st.FailureKind != lan.FailureNetworkUnreachable || !st.AutoRecovering {
			t.Fatalf("unexpected status after offline startup: %+v", st)
		}

		// User reconnects Wi-Fi in Xbox Settings and triggers manual Reconnect BEFORE first connect.
		online.Store(true)
		st, err := m.Reconnect(context.Background())
		if err != nil || !st.Connected || st.Generation != 1 {
			t.Fatalf("manual Reconnect before first connect failed: err=%v status=%+v", err, st)
		}
		// Cleanly stop tunnel so stability monitor exits inside synctest bubble.
		m.mu.Lock()
		tun := m.tunnel
		m.tunnel = nil
		m.mu.Unlock()
		if tun != nil {
			tun.stop()
		}
	})
}

func TestStabilityDropAt10sWithoutBrowserRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var resets atomic.Int32
		var events []stabilityEvent
		var evMu sync.Mutex

		r := &recovery{
			healthCheck: func(context.Context) healthResult {
				elapsed := time.Since(start)
				// Outage starts at t=10s (zero browser requests!) and clears after 1 reset.
				if elapsed >= 10*time.Second && resets.Load() == 0 {
					return healthResult{
						OK:          false,
						ExitOnline:  false,
						RouteReady:  false,
						FailureKind: lan.FailureExitNodeUnavailable,
						Message:     "Exit Node недоступен",
					}
				}
				return healthResult{OK: true, ExitOnline: true, RouteReady: true}
			},
			reset: func() { resets.Add(1) },
			onStability: func(ev stabilityEvent) {
				evMu.Lock()
				events = append(events, ev)
				evMu.Unlock()
			},
		}

		stable := r.runStabilityMonitor()
		if !stable {
			t.Fatalf("expected tunnel to recover and reach stability, events=%+v", events)
		}
		if resets.Load() != 1 {
			t.Fatalf("expected 1 tsnet reset after 10s outage, got %d", resets.Load())
		}
		// 12s to detect + 0.5s recheck + 2s reset wait + fresh 30s stability window = 44.5s.
		if got := time.Since(start); got < 44*time.Second || got > 46*time.Second {
			t.Fatalf("unexpected total stability duration: %v", got)
		}
	})
}

func TestStabilitySingleTransientFailureDoesNotReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var checks atomic.Int32
		r := &recovery{
			healthCheck: func(context.Context) healthResult {
				// Fail only on the 3rd check (t=9s); 0.5s recheck (4th check) succeeds!
				if checks.Add(1) == 3 {
					return healthResult{OK: false, FailureKind: lan.FailureExitNodeUnavailable}
				}
				return healthResult{OK: true, ExitOnline: true, RouteReady: true}
			},
			reset: func() { t.Fatal("single transient failure must not reset tsnet") },
		}

		if !r.runStabilityMonitor() {
			t.Fatal("single blip should still pass stability")
		}
		// 10 checks at 3s intervals + 1 recheck of 0.5s, ending at exact 30s window.
		if checks.Load() != 11 {
			t.Fatalf("expected 11 health checks (10 regular + 1 recheck), got %d", checks.Load())
		}
		if got := time.Since(start); got < 30*time.Second || got > 31*time.Second {
			t.Fatalf("unexpected stability duration: %v", got)
		}
	})
}

func TestStabilityFailureOnFinalCheckTriggersRecoveryAndReverification(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var resets atomic.Int32
		var routeLostOnce atomic.Bool

		r := &recovery{
			healthCheck: func(context.Context) healthResult {
				// Healthy all the way through t=27s; fails on final check at t=30s (route lost while ping might still work).
				if time.Since(start) >= 30*time.Second && resets.Load() == 0 {
					routeLostOnce.Store(true)
					return healthResult{
						OK:          false,
						ExitOnline:  true,
						RouteReady:  false,
						FailureKind: lan.FailureRouteUnavailable,
						Message:     "Маршрут через Exit Node отсутствует",
					}
				}
				return healthResult{OK: true, ExitOnline: true, RouteReady: true}
			},
			reset: func() { resets.Add(1) },
		}

		if !r.runStabilityMonitor() {
			t.Fatal("expected recovery after failure on final 30s check")
		}
		if !routeLostOnce.Load() || resets.Load() != 1 {
			t.Fatalf("expected final-check route failure and 1 reset, routeLost=%v resets=%d", routeLostOnce.Load(), resets.Load())
		}
		// 30s + 0.5s recheck + 2s reset + fresh 30s verification = 62.5s.
		if got := time.Since(start); got < 62*time.Second || got > 64*time.Second {
			t.Fatalf("expected fresh 30s re-verification after final-check failure, took %v", got)
		}
	})
}

func TestStabilityEnforcesOverallRetryLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var resets atomic.Int32
		var lastEvent stabilityEvent
		// Simulate intermittent tunnel that recovers on reset, then drops again every 3s.
		r := &recovery{
			healthCheck: func(context.Context) healthResult {
				// Succeed ONLY right after a reset (on odd checks after reset), then fail again.
				return healthResult{OK: false, FailureKind: lan.FailureExitNodeUnavailable}
			},
			reset: func() { resets.Add(1) },
			onStability: func(ev stabilityEvent) {
				lastEvent = ev
			},
		}

		if r.runStabilityMonitor() {
			t.Fatal("persistently broken tunnel must fail stability")
		}
		if resets.Load() != 2 {
			t.Fatalf("expected 2 reset attempts before stopping, got %d", resets.Load())
		}
		if lastEvent.State != "failed" || lastEvent.Hint == "" {
			t.Fatalf("expected failed event with Xbox settings hint, got %+v", lastEvent)
		}

		// Also verify overall cycle cap across multiple recovery+relapse cycles.
		var cycleResets atomic.Int32
		var checkInCycle atomic.Int32
		var failEvent stabilityEvent
		r2 := &recovery{
			healthCheck: func(context.Context) healthResult {
				// Pattern per outage: check fails, 0.5s recheck fails, reset runs, post-reset check succeeds!
				// Next 3s check fails again -> triggers next cycle until maxCycles (2) is exhausted!
				n := checkInCycle.Add(1)
				if n%3 == 0 {
					return healthResult{OK: true, ExitOnline: true, RouteReady: true}
				}
				return healthResult{OK: false, FailureKind: lan.FailureRouteUnavailable}
			},
			reset: func() { cycleResets.Add(1) },
			onStability: func(ev stabilityEvent) {
				failEvent = ev
			},
		}
		if r2.runStabilityMonitor() {
			t.Fatal("relapsing tunnel must hit overall recovery limit")
		}
		if cycleResets.Load() != defaultStabilityMaxCycles {
			t.Fatalf("expected exactly %d bounded cycles, got %d resets", defaultStabilityMaxCycles, cycleResets.Load())
		}
		if failEvent.State != "failed" {
			t.Fatalf("expected failed state at cycle limit, got %+v", failEvent)
		}
	})
}

func TestStabilityCancelsOnTunnelSwitchAndSerializesWithRepair(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var activeResets atomic.Int32
	var overlapDetected atomic.Bool
	var totalResets atomic.Int32
	resetStarted := make(chan struct{}, 4)

	r := &recovery{
		ctx: ctx,
		stabilityCfg: stabilityConfig{
			duration:    200 * time.Millisecond,
			interval:    20 * time.Millisecond,
			recheckWait: 15 * time.Millisecond,
			resetWait:   40 * time.Millisecond,
			maxResets:   2,
			maxCycles:   2,
		},
		healthCheck: func(context.Context) healthResult {
			ok := totalResets.Load() > 0
			return healthResult{OK: ok, ExitOnline: ok, RouteReady: ok}
		},
		reset: func() {
			if activeResets.Add(1) > 1 {
				overlapDetected.Store(true)
			}
			select {
			case resetStarted <- struct{}{}:
			default:
			}
			time.Sleep(15 * time.Millisecond)
			totalResets.Add(1)
			activeResets.Add(-1)
		},
	}

	done := make(chan bool, 1)
	go func() { done <- r.runStabilityMonitor() }()

	// Wait until stability monitor enters its reset path, then fire a concurrent repair().
	<-resetStarted
	repairDone := make(chan struct{})
	go func() {
		defer close(repairDone)
		_, _ = r.repair(time.Now().Add(-time.Second), false)
	}()
	time.Sleep(30 * time.Millisecond)

	// Cancel tunnel (simulating exit node switch).
	cancel()
	if ok := <-done; ok {
		t.Fatal("canceled stability monitor returned true")
	}
	<-repairDone
	if overlapDetected.Load() {
		t.Fatal("stability monitor ran reset in parallel with recovery.repair")
	}
}

func TestRejectedLoginWithPartialTailscaledStateAllowsRetryAndPreservesProtection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// 1. Rejected login writes a partial tailscaled.state file on disk.
		// That file size MUST NOT be treated as proof of registration; a subsequent
		// login attempt with a new valid key must receive the new key and succeed.
		dir := t.TempDir()
		var seenKeys []string
		m := &tunnelManager{
			disableAutoMon: true,
			policy: startupPolicy{
				budget:          10 * time.Second,
				attemptTimeout:  3 * time.Second,
				hasLocalNetwork: func() bool { return true },
			},
			upFn: func(ctx context.Context, stateDir, key string) (*tsnet.Server, *ipnstate.Status, error) {
				seenKeys = append(seenKeys, key)
				if len(seenKeys) == 1 {
					// Simulate tsnet writing a partial tailscaled.state before login rejection.
					if err := os.WriteFile(filepath.Join(stateDir, "tailscaled.state"), []byte(`{"_machinekey":"partial-unregistered-state-data"}`), 0o600); err != nil {
						t.Fatalf("write partial state: %v", err)
					}
					return nil, nil, classifyBackendError(errors.New("invalid auth key"), "NeedsLogin", key != "")
				}
				if key == "" {
					return nil, nil, classifyBackendError(nil, "NeedsLogin", false)
				}
				return &tsnet.Server{}, &ipnstate.Status{
					TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.10")},
				}, nil
			},
			configureFn: func(ctx context.Context, s *tsnet.Server, address string, _ func(stabilityEvent)) (*tunnel, *ipnstate.Status, error) {
				return testHealthyTunnel(), nil, nil
			},
		}

		if _, err := m.connectWithRetry(context.Background(), dir, "tskey-auth-kRejectedKey123", "100.72.33.44"); err == nil {
			t.Fatal("expected rejected login to fail")
		}
		if m.Status().Registered || m.Status().FailureKind != lan.FailureAuthFailed {
			t.Fatalf("rejected login left Registered=%v kind=%s", m.Status().Registered, m.Status().FailureKind)
		}
		if loadPersistedState(dir).Registered {
			t.Fatal("partial tailscaled.state must not mark persisted state as registered")
		}

		// Retry with a fresh valid key (manual connect / Setup) must NOT drop the key!
		st, err := m.Setup(context.Background(), lan.SetupRequest{
			AuthKey: "tskey-auth-kFreshValidKey456",
			ExitIP:  "100.72.33.44",
		})
		if err != nil || !st.Connected || !st.Registered {
			t.Fatalf("retry after rejected login failed: err=%v status=%+v", err, st)
		}
		if len(seenKeys) != 2 || seenKeys[1] != "tskey-auth-kFreshValidKey456" {
			t.Fatalf("new auth key was dropped on retry: seenKeys=%v", seenKeys)
		}

		// 2. Stale registered=true in xbox-tail-state.json hitting NeedsLogin must clear
		// Registered to false (in memory and on disk) so re-login with a new key works.
		staleDir := t.TempDir()
		if err := savePersistedState(staleDir, persistedState{ExitIP: "100.72.33.44", Registered: true}); err != nil {
			t.Fatal(err)
		}
		var staleKeys []string
		mStale := &tunnelManager{
			disableAutoMon: true,
			policy: startupPolicy{
				budget:          10 * time.Second,
				attemptTimeout:  3 * time.Second,
				hasLocalNetwork: func() bool { return true },
			},
			upFn: func(ctx context.Context, _, key string) (*tsnet.Server, *ipnstate.Status, error) {
				staleKeys = append(staleKeys, key)
				if key == "" {
					return nil, nil, classifyBackendError(nil, "NeedsLogin", false)
				}
				return &tsnet.Server{}, &ipnstate.Status{
					TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.11")},
				}, nil
			},
			configureFn: func(ctx context.Context, s *tsnet.Server, address string, _ func(stabilityEvent)) (*tunnel, *ipnstate.Status, error) {
				return testHealthyTunnel(), nil, nil
			},
		}
		mStale.initStateDir(staleDir)
		if !mStale.Status().Registered {
			t.Fatal("expected initial stale registered=true from state file")
		}
		if _, err := mStale.Setup(context.Background(), lan.SetupRequest{ExitIP: "100.72.33.44"}); err == nil {
			t.Fatal("expected NeedsLogin error for stale registration")
		}
		if mStale.Status().Registered || mStale.Status().FailureKind != lan.FailureRegistrationRequired {
			t.Fatalf("stale registration was not cleared on NeedsLogin: %+v", mStale.Status())
		}
		if loadPersistedState(staleDir).Registered {
			t.Fatal("stale registered=true remained on disk after NeedsLogin")
		}
		st, err = mStale.Setup(context.Background(), lan.SetupRequest{
			AuthKey: "tskey-auth-kReLoginKey789",
			ExitIP:  "100.72.33.44",
		})
		if err != nil || !st.Connected || !st.Registered {
			t.Fatalf("re-login after stale registered failed: err=%v status=%+v", err, st)
		}
		if len(staleKeys) != 2 || staleKeys[0] != "" || staleKeys[1] != "tskey-auth-kReLoginKey789" {
			t.Fatalf("unexpected keys on stale re-login: %v", staleKeys)
		}
	})
}
