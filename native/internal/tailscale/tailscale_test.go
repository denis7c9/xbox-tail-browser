package tailscale

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseExitNodes(t *testing.T) {
	raw := []byte(`{
		"BackendState": "Running",
		"Self": {
			"ID": "self-1",
			"HostName": "workstation",
			"DNSName": "workstation.example.ts.net.",
			"TailscaleIPs": ["100.64.0.1"],
			"Online": true,
			"ExitNodeOption": false
		},
		"Peer": {
			"k1": {
				"ID": "exit-b",
				"HostName": "exit-beta",
				"DNSName": "exit-beta.example.ts.net.",
				"TailscaleIPs": ["fd7a:115c:a1e0::2", "100.72.33.44"],
				"Online": true,
				"ExitNodeOption": true
			},
			"k2": {
				"ID": "exit-a",
				"HostName": "exit-alpha",
				"DNSName": "exit-alpha.example.ts.net.",
				"TailscaleIPs": ["100.72.33.10"],
				"Online": false,
				"ExitNodeOption": true
			},
			"k3": {
				"ID": "plain",
				"HostName": "nas",
				"DNSName": "nas.example.ts.net.",
				"TailscaleIPs": ["100.72.33.50"],
				"Online": true,
				"ExitNodeOption": false
			}
		}
	}`)

	online, err := ParseExitNodes(raw, true)
	if err != nil {
		t.Fatalf("ParseExitNodes(onlineOnly=true): %v", err)
	}
	if len(online) != 1 || online[0].IP != "100.72.33.44" || online[0].Hostname != "exit-beta" {
		t.Fatalf("unexpected online exit nodes: %+v", online)
	}

	all, err := ParseExitNodes(raw, false)
	if err != nil {
		t.Fatalf("ParseExitNodes(onlineOnly=false): %v", err)
	}
	if len(all) != 2 || !all[0].Online || all[1].Online {
		t.Fatalf("expected 2 exit nodes sorted online-first: %+v", all)
	}

	if _, err := ParseExitNodes([]byte(`{"BackendState":"Stopped"}`), true); err == nil {
		t.Fatal("expected error when local tailscale is stopped")
	}
}

func TestOAuthMintOneTimeAuthKey(t *testing.T) {
	const testClientSecret = "tskey-client-kTestOAuthSecret9999"
	const testAccessToken = "oauth-access-token-secret-value"
	const testMintedKey = "tskey-auth-kMintedSingleUseKey777"

	var sawTokenReq, sawKeyReq bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/oauth/token":
			sawTokenReq = true
			if r.Method != http.MethodPost {
				t.Errorf("token method=%s", r.Method)
			}
			if r.URL.RawQuery != "" {
				t.Errorf("OAuth secret/params must not be in query string: %s", r.URL.RawQuery)
			}
			body, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(body), "client_secret="+testClientSecret) {
				t.Errorf("missing client_secret in form body")
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"` + testAccessToken + `","token_type":"Bearer","expires_in":3600}`))
		case "/api/v2/tailnet/-/keys":
			sawKeyReq = true
			if r.Header.Get("Authorization") != "Bearer "+testAccessToken {
				t.Errorf("missing bearer access token")
			}
			var req createKeyRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode key req: %v", err)
			}
			c := req.Capabilities.Devices.Create
			if c.Reusable {
				t.Error("auth key must be single-use (reusable=false)")
			}
			if c.Ephemeral {
				t.Error("auth key must be non-ephemeral (ephemeral=false)")
			}
			if c.Preauthorized {
				t.Error("auth key must NOT bypass device approval (preauthorized=false)")
			}
			if len(c.Tags) != 1 || c.Tags[0] != "tag:xbox-browser" {
				t.Errorf("unexpected tags: %v", c.Tags)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"k123","key":"` + testMintedKey + `"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := &OAuthClient{BaseURL: srv.URL, HTTPClient: srv.Client()}

	// Tag validation must require tag: prefix.
	if _, _, err := client.MintOneTimeAuthKey(context.Background(), "cid", testClientSecret, "-", "xbox-browser"); err == nil {
		t.Fatal("accepted tag without tag: prefix")
	}

	id, key, err := client.MintOneTimeAuthKey(context.Background(), "cid-1", testClientSecret, "-", "tag:xbox-browser")
	if err != nil {
		t.Fatalf("MintOneTimeAuthKey: %v", err)
	}
	if !sawTokenReq || !sawKeyReq || id != "k123" || key != testMintedKey {
		t.Fatalf("unexpected mint result: id=%q sawToken=%v sawKey=%v", id, sawTokenReq, sawKeyReq)
	}

	// Verify errors redact secrets.
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "echo "+testClientSecret, http.StatusInternalServerError)
	}))
	defer errSrv.Close()
	errClient := &OAuthClient{BaseURL: errSrv.URL, HTTPClient: errSrv.Client()}
	_, _, err = errClient.MintOneTimeAuthKey(context.Background(), "cid-1", testClientSecret, "-", "tag:xbox-browser")
	if err == nil || strings.Contains(err.Error(), testClientSecret) {
		t.Fatalf("OAuth error leaked client_secret: %v", err)
	}
}
