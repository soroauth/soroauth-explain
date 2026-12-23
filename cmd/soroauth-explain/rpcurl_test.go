package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestCheckRPCURL pins which --rpc URLs are accepted. Plain http is accepted
// only to a loopback IP literal; everything else must be https.
func TestCheckRPCURL(t *testing.T) {
	tests := []struct {
		url      string
		ok       bool
		plainErr bool // refused specifically as non-loopback plain http
	}{
		{"https://soroban-testnet.stellar.org", true, false},
		{"https://soroban-testnet.stellar.org:443/rpc", true, false},
		{"https://127.0.0.1:8000", true, false},
		{"http://127.0.0.1:8000", true, false},
		{"http://127.0.0.1", true, false},
		{"http://127.8.9.10:1234/x", true, false},
		{"http://[::1]:8000", true, false},
		{"http://soroban-testnet.stellar.org", false, true},
		{"http://203.0.113.7:8000", false, true},
		{"http://10.0.0.1", false, true},
		{"http://[::ffff:203.0.113.7]", false, true},
		// A name is resolved at request time; only literals are trusted.
		{"http://localhost:8000", false, true},
		{"http://127.0.0.1.example.com", false, true},
		{"HTTP://127.0.0.1", true, false},
		{"ftp://127.0.0.1", false, false},
		{"soroban-testnet.stellar.org", false, false},
		{"https://", false, false},
		{"http://:8000", false, false},
		{"::", false, false},
		{"", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.url, func(t *testing.T) {
			err := checkRPCURL(tt.url)
			if (err == nil) != tt.ok {
				t.Fatalf("checkRPCURL(%q) = %v, want ok=%v", tt.url, err, tt.ok)
			}
			if got := errors.Is(err, errPlainHTTP); got != tt.plainErr {
				t.Fatalf("checkRPCURL(%q) = %v, want errPlainHTTP=%v", tt.url, err, tt.plainErr)
			}
		})
	}
}

// TestCLIRPCRequiresHTTPS runs the refusal through the real dispatcher: a
// usage error that says why, nothing on stdout, and no request made.
func TestCLIRPCRequiresHTTPS(t *testing.T) {
	e := loadEntry(t, "spec_set_price")
	for _, u := range []string{"http://soroban-testnet.stellar.org", "http://localhost:8000", "http://203.0.113.7:8000"} {
		t.Run(u, func(t *testing.T) {
			out, errOut, code := runCLI(t, "", "--entry", e.EntryXDR, "--rpc", u)
			if code != exitUsage || out != "" {
				t.Fatalf("code %d, stdout %q", code, out)
			}
			if !strings.Contains(errOut, "plain http is accepted only to a loopback address") || !strings.Contains(errOut, "use https") {
				t.Fatalf("stderr does not say why: %q", errOut)
			}
		})
	}
}

// TestRPCClientRefusesDowngradeRedirect: an accepted URL must not be able to
// hand the request on to a plain-http host by redirecting. The redirect
// target is a TEST-NET-3 address (RFC 5737); the client refuses it before
// dialling, so nothing leaves the machine.
func TestRPCClientRefusesDowngradeRedirect(t *testing.T) {
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://203.0.113.7:8000/rpc", http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	req, err := http.NewRequest(http.MethodPost, redirector.URL, strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := rpcClient().Do(req)
	if err == nil {
		resp.Body.Close()
		t.Fatal("redirect to plain http on a non-loopback host was followed")
	}
	if !errors.Is(err, errPlainHTTP) || !strings.Contains(err.Error(), "refused redirect") {
		t.Fatalf("unexpected error: %v", err)
	}

	t.Run("loopback_redirect_followed", func(t *testing.T) {
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		defer target.Close()
		hop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
		}))
		defer hop.Close()
		req, err := http.NewRequest(http.MethodPost, hop.URL, strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := rpcClient().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("status %d", resp.StatusCode)
		}
	})

	// Through the CLI, a refused redirect is a failed fetch: it degrades to
	// the offline rendering with a note on stderr, and never fails the command.
	t.Run("cli_degrades", func(t *testing.T) {
		e := loadEntry(t, "spec_set_price")
		bare := e
		bare.Specs = nil
		offline, _, code := runCLI(t, "", "--entry", bare.EntryXDR, "--network", "testnet")
		if code != exitOK {
			t.Fatalf("offline code %d", code)
		}
		out, errOut, code := runCLI(t, "", "--entry", e.EntryXDR, "--network", "testnet", "--rpc", redirector.URL)
		if code != exitOK || out != offline || !strings.Contains(errOut, "refused redirect") {
			t.Fatalf("code %d, stderr %q\n%s", code, errOut, out)
		}
	})
}
