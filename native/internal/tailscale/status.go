package tailscale

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"sort"
	"strings"

	"xbox-tail-browser/native/internal/lan"
)

var (
	ErrTailscaleCLIUnavailable = errors.New("утилита tailscale не найдена в PATH на этом ПК")
	ErrNoActiveExitNodes       = errors.New("не найден ни один активный (online) Exit Node в локальном tailscale status --json")
)

// StatusRunner runs `tailscale status --json` (injectable in unit tests).
type StatusRunner func(ctx context.Context) ([]byte, error)

// DefaultStatusRunner executes the local `tailscale status --json` command.
func DefaultStatusRunner(ctx context.Context) ([]byte, error) {
	bin, err := exec.LookPath("tailscale")
	if err != nil {
		return nil, ErrTailscaleCLIUnavailable
	}
	cmd := exec.CommandContext(ctx, bin, "status", "--json")
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("ошибка выполнения tailscale status --json: %s", lan.RedactSecrets(msg))
	}
	return outBuf.Bytes(), nil
}

type localStatusJSON struct {
	BackendState string                    `json:"BackendState"`
	Self         *localPeerJSON            `json:"Self"`
	Peer         map[string]*localPeerJSON `json:"Peer"`
}

type localPeerJSON struct {
	ID             string   `json:"ID"`
	HostName       string   `json:"HostName"`
	DNSName        string   `json:"DNSName"`
	TailscaleIPs   []string `json:"TailscaleIPs"`
	Online         bool     `json:"Online"`
	ExitNodeOption bool     `json:"ExitNodeOption"`
	ExitNode       bool     `json:"ExitNode"`
}

// ParseExitNodes extracts Exit Node candidates from `tailscale status --json` output.
// When onlineOnly is true, only online Exit Nodes are returned.
func ParseExitNodes(raw []byte, onlineOnly bool) ([]lan.ExitNodeInfo, error) {
	var st localStatusJSON
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("некорректный JSON от tailscale status --json: %w", err)
	}
	if st.BackendState != "" && st.BackendState != "Running" {
		return nil, fmt.Errorf("локальный Tailscale на ПК не запущен (состояние: %s)", st.BackendState)
	}

	seen := make(map[string]struct{})
	var out []lan.ExitNodeInfo
	addPeer := func(p *localPeerJSON) {
		if p == nil || !p.ExitNodeOption {
			return
		}
		if onlineOnly && !p.Online {
			return
		}
		primary, validIPs := pickTailscaleIPs(p.TailscaleIPs)
		if primary == "" {
			return
		}
		key := p.ID
		if key == "" {
			key = primary
		}
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, lan.ExitNodeInfo{
			ID:           p.ID,
			Hostname:     strings.TrimSpace(p.HostName),
			DNSName:      strings.TrimSuffix(strings.TrimSpace(p.DNSName), "."),
			IP:           primary,
			TailscaleIPs: validIPs,
			Online:       p.Online,
			Active:       p.ExitNode,
		})
	}

	addPeer(st.Self)
	for _, p := range st.Peer {
		addPeer(p)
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
	return out, nil
}

// DiscoverExitNodes queries the local Tailscale daemon for Exit Nodes.
func DiscoverExitNodes(ctx context.Context, runner StatusRunner, onlineOnly bool) ([]lan.ExitNodeInfo, error) {
	if runner == nil {
		runner = DefaultStatusRunner
	}
	raw, err := runner(ctx)
	if err != nil {
		return nil, err
	}
	return ParseExitNodes(raw, onlineOnly)
}

// MatchExitNode finds a candidate by Tailscale IP, hostname, DNS name, or ID.
func MatchExitNode(candidates []lan.ExitNodeInfo, selector string) (lan.ExitNodeInfo, bool) {
	sel := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(selector)), ".")
	if sel == "" {
		return lan.ExitNodeInfo{}, false
	}
	for _, c := range candidates {
		if strings.EqualFold(c.IP, sel) || strings.EqualFold(c.ID, sel) ||
			strings.EqualFold(c.Hostname, sel) || strings.EqualFold(c.DNSName, sel) {
			return c, true
		}
		for _, ip := range c.TailscaleIPs {
			if strings.EqualFold(ip, sel) {
				return c, true
			}
		}
	}
	return lan.ExitNodeInfo{}, false
}

func pickTailscaleIPs(raw []string) (primary string, valid []string) {
	for _, s := range raw {
		addr, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		str := addr.String()
		valid = append(valid, str)
		if primary == "" || (addr.Is4() && !strings.Contains(primary, ".")) {
			primary = str
		}
	}
	return primary, valid
}
