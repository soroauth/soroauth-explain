package spec

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stellar/go-stellar-sdk/xdr"
)

func codeKey(hash xdr.Hash) xdr.LedgerKey {
	return xdr.LedgerKey{Type: xdr.LedgerEntryTypeContractCode, ContractCode: &xdr.LedgerKeyContractCode{Hash: hash}}
}

func wasmExe(hash *xdr.Hash) xdr.ContractExecutable {
	return xdr.ContractExecutable{Type: xdr.ContractExecutableTypeContractExecutableWasm, WasmHash: hash}
}

func rawFor(t testing.TB, f *fakeRPC, key xdr.LedgerKey, body string) {
	t.Helper()
	k, err := xdr.MarshalBase64(key)
	if err != nil {
		t.Fatal(err)
	}
	f.raw[k] = body
}

// TestRPCRefusesMalformedResponses: every way an RPC can answer
// getLedgerEntries with something other than the contract's instance and its
// code is refused with an error that says which, and never yields a spec.
// Each case serves one contract, so a refusal cannot come from another
// case's setup.
func TestRPCRefusesMalformedResponses(t *testing.T) {
	wasm := loadOracle(t)
	hash := xdr.Hash(sha256.Sum256(wasm))
	notWasm := []byte("this is not a wasm module")
	notWasmHash := xdr.Hash(sha256.Sum256(notWasm))

	tests := map[string]struct {
		setup func(t *testing.T, f *fakeRPC, addr xdr.ScAddress)
		want  string
		is    error // a sentinel the error must match, if any
	}{
		// The instance key answered with an entry of another type entirely.
		"instance_is_account": {
			setup: func(t *testing.T, f *fakeRPC, addr xdr.ScAddress) {
				var pk xdr.Uint256
				f.put(t, instanceKey(addr), xdr.LedgerEntryData{Type: xdr.LedgerEntryTypeAccount, Account: &xdr.AccountEntry{
					AccountId: xdr.AccountId{Type: xdr.PublicKeyTypePublicKeyTypeEd25519, Ed25519: &pk},
				}})
			},
			want: "instance entry is not contract data",
		},
		// Contract data whose value is not a contract instance.
		"instance_holds_u32": {
			setup: func(t *testing.T, f *fakeRPC, addr xdr.ScAddress) {
				u := xdr.Uint32(7)
				f.put(t, instanceKey(addr), xdr.LedgerEntryData{Type: xdr.LedgerEntryTypeContractData, ContractData: &xdr.ContractDataEntry{
					Contract: addr, Key: xdr.ScVal{Type: xdr.ScValTypeScvLedgerKeyContractInstance},
					Durability: xdr.ContractDataDurabilityPersistent,
					Val:        xdr.ScVal{Type: xdr.ScValTypeScvU32, U32: &u},
				}})
			},
			want: "instance entry holds no instance",
		},
		// A wasm instance whose code entry the RPC does not have.
		"code_missing": {
			setup: func(t *testing.T, f *fakeRPC, addr xdr.ScAddress) {
				f.put(t, instanceKey(addr), instance(addr, wasmExe(&hash)))
			},
			want: "code: rpc returned 0 entries, want 1",
		},
		// The code key answered with contract data instead of contract code.
		"code_is_contract_data": {
			setup: func(t *testing.T, f *fakeRPC, addr xdr.ScAddress) {
				f.put(t, instanceKey(addr), instance(addr, wasmExe(&hash)))
				f.put(t, codeKey(hash), instance(addr, wasmExe(&hash)))
			},
			want: "code entry is not contract code",
		},
		// Code that hashes correctly but is not a wasm module: the fetch
		// succeeds and the parse refuses it.
		"code_not_wasm": {
			setup: func(t *testing.T, f *fakeRPC, addr xdr.ScAddress) {
				f.put(t, instanceKey(addr), instance(addr, wasmExe(&notWasmHash)))
				f.put(t, codeKey(notWasmHash), codeEntry(notWasmHash, notWasm))
			},
			want: "not a wasm module",
			is:   ErrMalformed,
		},
		"two_entries": {
			setup: func(t *testing.T, f *fakeRPC, addr xdr.ScAddress) {
				rawFor(t, f, instanceKey(addr), `{"jsonrpc":"2.0","id":1,"result":{"entries":[{"xdr":"AAAA"},{"xdr":"AAAA"}]}}`)
			},
			want: "rpc returned 2 entries, want 1",
		},
		"not_json": {
			setup: func(t *testing.T, f *fakeRPC, addr xdr.ScAddress) {
				rawFor(t, f, instanceKey(addr), `<html>gateway timeout</html>`)
			},
			want: "rpc response: invalid character",
		},
		"entry_not_base64": {
			setup: func(t *testing.T, f *fakeRPC, addr xdr.ScAddress) {
				rawFor(t, f, instanceKey(addr), `{"jsonrpc":"2.0","id":1,"result":{"entries":[{"xdr":"!!not base64!!"}]}}`)
			},
			want: "rpc entry:",
		},
		// Valid base64 that is not a LedgerEntryData: an unknown union
		// discriminant.
		"entry_not_xdr": {
			setup: func(t *testing.T, f *fakeRPC, addr xdr.ScAddress) {
				rawFor(t, f, instanceKey(addr), `{"jsonrpc":"2.0","id":1,"result":{"entries":[{"xdr":"/////w=="}]}}`)
			},
			want: "rpc entry:",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			f := &fakeRPC{entries: map[string]xdr.LedgerEntryData{}, raw: map[string]string{}}
			c, addr := contractAddr(t, 7)
			tt.setup(t, f, addr)
			srv := httptest.NewServer(f)
			defer srv.Close()

			s, err := RPC{URL: srv.URL}.Spec(context.Background(), c)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tt.want)
			}
			if tt.is != nil && !errors.Is(err, tt.is) {
				t.Fatalf("err = %v, want errors.Is %v", err, tt.is)
			}
			if s.Len() != 0 {
				t.Fatalf("a refused fetch returned a spec with %d functions", s.Len())
			}
			if !strings.Contains(err.Error(), c) {
				t.Fatalf("err = %v, does not name the contract %s", err, c)
			}
		})
	}
}

// failingBody is a response body whose Read always fails.
type failingBody struct{}

func (failingBody) Read([]byte) (int, error) { return 0, errors.New("connection reset mid-body") }
func (failingBody) Close() error             { return nil }

// roundTrip lets a test supply its own http.RoundTripper.
type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestRPCRefusesTransportFailures: failures below the JSON-RPC layer (an
// unusable URL, a non-200 status, a body that breaks off, an address that is
// not one) are errors, not empty specs.
func TestRPCRefusesTransportFailures(t *testing.T) {
	c, _ := contractAddr(t, 8)
	status500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "internal", http.StatusInternalServerError)
	}))
	defer status500.Close()

	tests := map[string]struct {
		rpc      RPC
		contract string
		want     string
	}{
		"status_500": {RPC{URL: status500.URL}, c, "rpc status 500"},
		"bad_url":    {RPC{URL: "://no-scheme"}, c, "missing protocol scheme"},
		"body_breaks": {RPC{URL: "http://rpc.invalid", Client: &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: failingBody{}, Header: http.Header{}}, nil
		})}}, c, "connection reset mid-body"},
		"not_an_address": {RPC{URL: status500.URL}, "not-an-address", "spec: fetch not-an-address:"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			s, err := tt.rpc.Spec(context.Background(), tt.contract)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tt.want)
			}
			if s.Len() != 0 {
				t.Fatalf("a refused fetch returned a spec with %d functions", s.Len())
			}
		})
	}
}

// TestRPCNotAddressMakesNoRequest: an argument that does not parse as a
// contract address is refused before anything is sent.
func TestRPCNotAddressMakesNoRequest(t *testing.T) {
	sent := 0
	client := &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		sent++
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("{}")), Header: http.Header{}}, nil
	})}
	for _, bad := range []string{"", "not-an-address", "GAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQDZ7H"} {
		if _, err := (RPC{URL: "http://rpc.invalid", Client: client}).Wasm(context.Background(), bad); err == nil {
			t.Errorf("Wasm(%q) succeeded", bad)
		}
	}
	if sent != 0 {
		t.Fatalf("%d requests sent for addresses that are not contracts", sent)
	}
}

// TestRPCRefusesEntryForAnotherKey: an RPC that answers the instance key with
// a different contract's instance, or with this contract's temporary entry
// under the instance key, is refused with ErrWrongEntry. Before this check,
// the first case returned the other contract's spec: its code hashes to the
// wasm hash in the instance the same response supplied, so the hash check
// alone could not tell.
func TestRPCRefusesEntryForAnotherKey(t *testing.T) {
	wasm := loadOracle(t)
	hash := xdr.Hash(sha256.Sum256(wasm))

	tests := map[string]func(addr, other xdr.ScAddress) xdr.LedgerEntryData{
		"other_contract": func(_, other xdr.ScAddress) xdr.LedgerEntryData {
			return instance(other, wasmExe(&hash))
		},
		"temporary_durability": func(addr, _ xdr.ScAddress) xdr.LedgerEntryData {
			d := instance(addr, wasmExe(&hash))
			d.ContractData.Durability = xdr.ContractDataDurabilityTemporary
			return d
		},
		"other_key": func(addr, _ xdr.ScAddress) xdr.LedgerEntryData {
			d := instance(addr, wasmExe(&hash))
			sym := xdr.ScSymbol("Admin")
			d.ContractData.Key = xdr.ScVal{Type: xdr.ScValTypeScvSymbol, Sym: &sym}
			return d
		},
	}
	for name, served := range tests {
		t.Run(name, func(t *testing.T) {
			f := &fakeRPC{entries: map[string]xdr.LedgerEntryData{}, raw: map[string]string{}}
			c, addr := contractAddr(t, 9)
			_, other := contractAddr(t, 10)
			f.put(t, instanceKey(addr), served(addr, other))
			f.put(t, codeKey(hash), codeEntry(hash, wasm))
			srv := httptest.NewServer(f)
			defer srv.Close()

			s, err := RPC{URL: srv.URL}.Spec(context.Background(), c)
			if !errors.Is(err, ErrWrongEntry) {
				t.Fatalf("err = %v, want ErrWrongEntry", err)
			}
			if s.Len() != 0 {
				t.Fatalf("a refused fetch returned a spec with %d functions", s.Len())
			}
			if f.requests != 1 {
				t.Fatalf("%d requests, want 1: the code must not be fetched for a wrong instance", f.requests)
			}
		})
	}
}

// TestRPCErrorMessageIsBoundedAndEscaped: an RPC's own error message reaches
// the CLI's stderr through Wasm's error, so a hostile or broken RPC must not
// be able to put a terminal escape sequence there, or fill stderr with up to
// maxResponseBytes of text. The message is quoted, cut to
// maxRPCMessageBytes, and the cut is said.
func TestRPCErrorMessageIsBoundedAndEscaped(t *testing.T) {
	tests := map[string]struct {
		msg  string
		want string // the whole error text after "rpc error: "
	}{
		"plain":           {"boom", `"boom"`},
		"escape_sequence": {"\x1b[2J\x1b[Hsoroauth-explain: decoded\nok", `"\x1b[2J\x1b[Hsoroauth-explain: decoded\nok"`},
		"at_bound":        {strings.Repeat("a", maxRPCMessageBytes), `"` + strings.Repeat("a", maxRPCMessageBytes) + `"`},
		"past_bound": {strings.Repeat("a", maxRPCMessageBytes) + strings.Repeat("b", 10000),
			`"` + strings.Repeat("a", maxRPCMessageBytes) + `" (cut from 10256 bytes)`},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			f := &fakeRPC{entries: map[string]xdr.LedgerEntryData{}, raw: map[string]string{}}
			c, addr := contractAddr(t, 1)
			body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "error": map[string]any{"code": -32600, "message": tt.msg}})
			if err != nil {
				t.Fatal(err)
			}
			rawFor(t, f, instanceKey(addr), string(body))
			srv := httptest.NewServer(f)
			defer srv.Close()
			_, err = RPC{URL: srv.URL}.Wasm(context.Background(), c)
			if err == nil {
				t.Fatal("an RPC error yielded code")
			}
			msg := err.Error()
			if _, got, ok := strings.Cut(msg, "rpc error: "); !ok || got != tt.want {
				t.Fatalf("err = %q, want it to end \"rpc error: %s\"", msg, tt.want)
			}
			for _, r := range msg {
				if r < 0x20 || r == 0x7f {
					t.Fatalf("err carries control rune %U: %q", r, msg)
				}
			}
		})
	}
}
