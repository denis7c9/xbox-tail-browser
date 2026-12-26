package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"
	"xbox-tail-browser/native/internal/lan"
)

const (
	xboxNetworkSettingsHint = "Проверьте подключение в системных настройках Xbox (Настройки → Общие → Параметры сети) и нажмите «Восстановить Tailscale» или выполните xbox-tail reconnect."
	approvalPendingHint     = "Одобрите устройство xbox-browser в панели Tailscale (Machines), затем нажмите «Восстановить Tailscale» или выполните xbox-tail reconnect — новый ключ не нужен."
	registrationHint        = "Нажмите «Настроить с ПК» на Xbox (или введите одноразовый auth key вручную), затем запустите xbox-tail setup."
)

type classifiedError struct {
	kind              string
	message           string
	hint              string
	retryable         bool
	registered        bool
	clearRegistration bool
}

func (e *classifiedError) Error() string {
	return e.message
}

func newClassifiedError(kind, message, hint string, retryable bool) *classifiedError {
	return &classifiedError{
		kind:      kind,
		message:   lan.RedactSecrets(message),
		hint:      lan.RedactSecrets(hint),
		retryable: retryable,
	}
}

type startupPolicy struct {
	budget          time.Duration
	attemptTimeout  time.Duration
	retryBackoffs   []time.Duration
	returnBackoffs  []time.Duration
	hasLocalNetwork func() bool
}

func (p startupPolicy) withDefaults() startupPolicy {
	if p.budget <= 0 {
		p.budget = 30 * time.Second
	}
	if p.attemptTimeout <= 0 {
		p.attemptTimeout = 12 * time.Second
	}
	if len(p.retryBackoffs) == 0 {
		p.retryBackoffs = []time.Duration{2 * time.Second, 3 * time.Second, 5 * time.Second, 5 * time.Second}
	}
	if len(p.returnBackoffs) == 0 {
		p.returnBackoffs = []time.Duration{5 * time.Second, 10 * time.Second, 15 * time.Second, 20 * time.Second, 30 * time.Second, 30 * time.Second}
	}
	if p.hasLocalNetwork == nil {
		p.hasLocalNetwork = defaultHasLocalNetwork
	}
	return p
}

// defaultHasLocalNetwork checks for any non-loopback, non-link-local IP via Go's
// net package (no UWP WiFi or NetworkInformation APIs).
func defaultHasLocalNetwork() bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return true // Don't falsely block startup if enumeration fails in sandbox.
	}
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
		if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() {
			continue
		}
		return true
	}
	return false
}

// classifyBackendError distinguishes auth/registration errors from transient
// network outages so auth failures never enter a retry loop.
func classifyBackendError(err error, backendState string, hasAuthKey bool) *classifiedError {
	if err != nil {
		var ce *classifiedError
		if errors.As(err, &ce) {
			return ce
		}
		if errors.Is(err, context.Canceled) {
			return newClassifiedError(lan.FailureCanceled, "Подключение Tailscale отменено", "", false)
		}
	}

	raw := ""
	if err != nil {
		raw = strings.ToLower(err.Error())
	}

	switch backendState {
	case "NeedsMachineAuth":
		ce := newClassifiedError(
			lan.FailureApprovalPending,
			"Устройство xbox-browser зарегистрировано и ожидает одобрения в Tailscale",
			approvalPendingHint,
			false,
		)
		ce.registered = true
		return ce
	case "NeedsLogin":
		if !hasAuthKey {
			ce := newClassifiedError(
				lan.FailureRegistrationRequired,
				"Tailscale не зарегистрирован: нужен одноразовый ключ авторизации",
				registrationHint,
				false,
			)
			ce.clearRegistration = true
			return ce
		}
		ce := newClassifiedError(
			lan.FailureAuthFailed,
			"Ошибка авторизации Tailscale: ключ недействителен, истёк или уже использован",
			"Выпустите новый одноразовый ключ (xbox-tail setup) или введите его вручную.",
			false,
		)
		ce.clearRegistration = true
		return ce
	}

	// Detect auth / key errors reported by Tailscale control plane.
	for _, token := range []string{
		"invalid key", "auth key", "authkey", "key expired", "key not found",
		"unauthorized", "forbidden", "node key", "tagged", "invalid tag",
		"not authorized", "401", "403", "needslogin",
	} {
		if strings.Contains(raw, token) {
			ce := newClassifiedError(
				lan.FailureAuthFailed,
				"Ошибка авторизации Tailscale: проверьте одноразовый ключ и тег OAuth",
				"Выпустите новый одноразовый ключ (xbox-tail setup) или введите его вручную.",
				false,
			)
			ce.clearRegistration = true
			return ce
		}
	}

	if strings.Contains(raw, "needsmachineauth") || strings.Contains(raw, "machine approval") {
		ce := newClassifiedError(
			lan.FailureApprovalPending,
			"Устройство xbox-browser зарегистрировано и ожидает одобрения в Tailscale",
			approvalPendingHint,
			false,
		)
		ce.registered = true
		return ce
	}

	return newClassifiedError(
		lan.FailureNetworkUnreachable,
		"Сеть или сервер управления Tailscale недоступны",
		xboxNetworkSettingsHint,
		true,
	)
}

// bringUpServer starts tsnet and watches IPN state transitions so NeedsLogin,
// NeedsMachineAuth, and backend auth errors are detected promptly instead of
// hanging until the timeout expires.
func bringUpServer(ctx context.Context, s *tsnet.Server, hasAuthKey bool) (*ipnstate.Status, error) {
	lc, err := s.LocalClient()
	if err != nil {
		return nil, classifyBackendError(err, "", hasAuthKey)
	}
	watcher, err := lc.WatchIPNBus(ctx, ipn.NotifyInitialState)
	if err != nil {
		return nil, classifyBackendError(err, "", hasAuthKey)
	}
	defer watcher.Close()

	var lastState ipn.State
	var stateTimer *time.Timer
	var stateTimerC <-chan time.Time
	resetStateTimer := func(d time.Duration) {
		if stateTimer != nil {
			stateTimer.Stop()
		}
		stateTimer = time.NewTimer(d)
		stateTimerC = stateTimer.C
	}
	stopStateTimer := func() {
		if stateTimer != nil {
			stateTimer.Stop()
			stateTimer = nil
			stateTimerC = nil
		}
	}
	defer stopStateTimer()

	type nextItem struct {
		n   ipn.Notify
		err error
	}
	ch := make(chan nextItem, 1)
	go func() {
		for {
			n, werr := watcher.Next()
			select {
			case ch <- nextItem{n: n, err: werr}:
			case <-ctx.Done():
				return
			}
			if werr != nil {
				return
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			backendState := lastState.String()
			probeCtx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			if st, serr := lc.StatusWithoutPeers(probeCtx); serr == nil && st != nil && st.BackendState != "" {
				backendState = st.BackendState
			}
			cancel()
			if errors.Is(ctx.Err(), context.Canceled) {
				return nil, newClassifiedError(lan.FailureCanceled, "Подключение Tailscale отменено", "", false)
			}
			return nil, classifyBackendError(ctx.Err(), backendState, hasAuthKey)

		case <-stateTimerC:
			stopStateTimer()
			if lastState == ipn.NeedsMachineAuth {
				return nil, classifyBackendError(nil, "NeedsMachineAuth", hasAuthKey)
			}
			if lastState == ipn.NeedsLogin {
				return nil, classifyBackendError(nil, "NeedsLogin", hasAuthKey)
			}

		case item := <-ch:
			if item.err != nil {
				return nil, classifyBackendError(item.err, lastState.String(), hasAuthKey)
			}
			n := item.n
			if n.ErrMessage != nil && strings.TrimSpace(*n.ErrMessage) != "" {
				return nil, classifyBackendError(errors.New(*n.ErrMessage), lastState.String(), hasAuthKey)
			}
			if n.BrowseToURL != nil && *n.BrowseToURL != "" && !hasAuthKey {
				return nil, classifyBackendError(nil, "NeedsLogin", false)
			}
			if n.State != nil {
				lastState = *n.State
				switch lastState {
				case ipn.Running:
					stopStateTimer()
					st, serr := lc.Status(ctx)
					if serr != nil {
						return nil, classifyBackendError(serr, "Running", hasAuthKey)
					}
					if len(st.TailscaleIPs) == 0 {
						return nil, newClassifiedError(lan.FailureNetworkUnreachable, "Tailscale запущен, но IP-адрес ещё не получен", xboxNetworkSettingsHint, true)
					}
					return st, nil
				case ipn.NeedsMachineAuth:
					resetStateTimer(2 * time.Second)
				case ipn.NeedsLogin:
					if hasAuthKey {
						resetStateTimer(4 * time.Second)
					} else {
						resetStateTimer(1500 * time.Millisecond)
					}
				default:
					stopStateTimer()
				}
			}
		}
	}
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func formatRetryMessage(kind string, attempt int, wait time.Duration) string {
	switch kind {
	case lan.FailureExitNodeUnavailable:
		return fmt.Sprintf("Exit Node пока недоступен, повтор (попытка %d) через %d с…", attempt, int(wait.Seconds()))
	case lan.FailureRouteUnavailable:
		return fmt.Sprintf("Маршрут через Exit Node ещё не готов, повтор (попытка %d) через %d с…", attempt, int(wait.Seconds()))
	default:
		return fmt.Sprintf("Ожидание сети для Tailscale (попытка %d), повтор через %d с…", attempt, int(wait.Seconds()))
	}
}
