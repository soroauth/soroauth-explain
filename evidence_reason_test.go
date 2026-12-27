package explain_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/soroauth/soroauth-explain/spec"
)

// TestSpecFailureReason ties the evidence document's spec-failure reasons to
// the errors the spec package really returns, so a reworded sentinel cannot
// silently move recorded contracts into the wrong row.
func TestSpecFailureReason(t *testing.T) {
	const contract = "CAAL5BZAQ3W2G5CZX4HVLWNQIJISQ62ZNXXYCX2LONG4FFLRRYEYONZC"

	_, noSpec := spec.FromWasm([]byte("\x00asm\x01\x00\x00\x00"))
	unreadableWasm := append([]byte("\x00asm\x01\x00\x00\x00\x00\x13\x0econtractspecv0"), 0xff, 0xff, 0xff, 0xff)
	_, unreadable := spec.FromWasm(unreadableWasm)
	_, notWasmModule := spec.FromWasm([]byte("not wasm"))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	_, fetchFailed := spec.RPC{URL: srv.URL}.Wasm(context.Background(), contract)

	cases := []struct {
		name string
		err  error
		want string
	}{
		// spec/fetch.go wraps ErrNotWasm this way; RPC.Wasm needs a ledger
		// to return it, which the spec package's own tests provide.
		{"not_wasm", fmt.Errorf("spec: fetch %s: %w", contract, spec.ErrNotWasm), "the contract runs no wasm (a Stellar Asset Contract), so it has no spec"},
		{"no_spec_section", noSpec, "the contract's code declares no contract spec"},
		{"spec_does_not_decode", unreadable, "the contract's code or spec could not be read"},
		{"code_is_not_wasm", notWasmModule, "the contract's code or spec could not be read"},
		{"fetch_failed", fetchFailed, "the contract's code could not be fetched"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.err == nil {
				t.Fatal("the spec package returned no error to classify")
			}
			if got := specFailureReason(c.err.Error()); got != c.want {
				t.Fatalf("specFailureReason(%q) = %q, want %q", c.err, got, c.want)
			}
		})
	}

	got := specFailures(LiveSpecs{Contracts: map[string]LiveContract{
		"a": {WasmSHA256: "00"},
		"b": {Error: noSpec.Error()},
		"c": {Error: unreadable.Error()},
		"d": {Error: unreadable.Error()},
	}})
	if len(got) != 2 || got["the contract's code declares no contract spec"] != 1 || got["the contract's code or spec could not be read"] != 2 {
		t.Fatalf("specFailures = %v", got)
	}
}
