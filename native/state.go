package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"xbox-tail-browser/native/internal/lan"
)

const persistedStateFile = "xbox-tail-state.json"

// persistedState stores non-secret Xbox Tailscale configuration in LocalFolder.
// Auth keys are NEVER written here. Registration is recorded ONLY after tsnet
// reaches Running or NeedsMachineAuth — never inferred from tailscaled.state
// file size, because rejected logins can leave a partial tailscaled.state file.
type persistedState struct {
	ExitIP     string    `json:"exit_ip,omitempty"`
	Registered bool      `json:"registered"`
	UpdatedAt  time.Time `json:"updated_at"`
}

func loadPersistedState(dir string) persistedState {
	if strings.TrimSpace(dir) == "" {
		return persistedState{}
	}
	var st persistedState
	data, err := os.ReadFile(filepath.Join(dir, persistedStateFile))
	if err == nil {
		_ = json.Unmarshal(data, &st)
	}
	st.ExitIP = strings.TrimSpace(st.ExitIP)
	return st
}

func savePersistedState(dir string, st persistedState) error {
	if strings.TrimSpace(dir) == "" {
		return nil
	}
	st.ExitIP = strings.TrimSpace(st.ExitIP)
	st.UpdatedAt = time.Now().UTC()
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return lan.WriteFileAtomic(filepath.Join(dir, persistedStateFile), data, 0o600)
}
