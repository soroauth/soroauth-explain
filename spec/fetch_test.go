package spec

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stellar/go-stellar-sdk/strkey"
	"github.com/stellar/go-stellar-sdk/xdr"
)

func contractAddr(t testing.TB, b byte) (string, xdr.ScAddress) {
	t.Helper()
	var id xdr.ContractId
	for i := range id {
		id[i] = b
	}
	s, err := strkey.Encode(strkey.VersionByteContract, id[:])
	if err != nil {
		t.Fatal(err)
	}
	return s, xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeContract, ContractId: &id}
}

// fakeRPC answers getLedgerEntries from a table of ledger keys to entries,
// and records how many requests it served.
type fakeRPC struct {
	entries  map[string]xdr.LedgerEntryData
	raw      map[string]string // key -> literal response body, overriding entries
	requests int
}

func (f *fakeRPC) put(t testing.TB, key xdr.LedgerKey, data xdr.LedgerEntryData) {
	t.Helper()
	k, err := xdr.MarshalBase64(key)
	if err != nil {
		t.Fatal(err)
	}
	f.entries[k] = data
}

func (f *fakeRPC) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.requests++
	var req struct {
		Method string `json:"method"`
		Params struct {
			Keys []string `json:"keys"`
		} `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Method != "getLedgerEntries" || len(req.Params.Keys) != 1 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	key := req.Params.Keys[0]
	if body, ok := f.raw[key]; ok {
		w.Write([]byte(body))
		return
	}
	var entries []map[string]string
	if data, ok := f.entries[key]; ok {
		b64, _ := xdr.MarshalBase64(data)
		entries = append(entries, map[string]string{"key": key, "xdr": b64})
	}
	json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{"entries": entries}})
}

func instanceKey(addr xdr.ScAddress) xdr.LedgerKey {
	return xdr.LedgerKey{Type: xdr.LedgerEntryTypeContractData, ContractData: &xdr.LedgerKeyContractData{
		Contract: addr, Key: xdr.ScVal{Type: xdr.ScValTypeScvLedgerKeyContractInstance}, Durability: xdr.ContractDataDurabilityPersistent,
	}}
}

func instance(addr xdr.ScAddress, exe xdr.ContractExecutable) xdr.LedgerEntryData {
	inst := xdr.ScContractInstance{Executable: exe}
	return xdr.LedgerEntryData{Type: xdr.LedgerEntryTypeContractData, ContractData: &xdr.ContractDataEntry{
		Contract: addr, Key: xdr.ScVal{Type: xdr.ScValTypeScvLedgerKeyContractInstance},
		Durability: xdr.ContractDataDurabilityPersistent,
		Val:        xdr.ScVal{Type: xdr.ScValTypeScvContractInstance, Instance: &inst},
	}}
}

func codeEntry(hash xdr.Hash, code []byte) xdr.LedgerEntryData {
	return xdr.LedgerEntryData{Type: xdr.LedgerEntryTypeContractCode, ContractCode: &xdr.ContractCodeEntry{Hash: hash, Code: code}}
}

// world serves: a wasm contract running the recorded oracle code, a Stellar
// Asset Contract, a contract whose code entry does not hash to its instance's
// hash, a contract with no instance at all, and a wasm contract with no spec
// section.
func world(t *testing.T) (*fakeRPC, map[string]string) {
	t.Helper()
	f := &fakeRPC{entries: map[string]xdr.LedgerEntryData{}, raw: map[string]string{}}
	wasm := loadOracle(t)
	hash := xdr.Hash(sha256.Sum256(wasm))

	oracle, oracleAddr := contractAddr(t, 1)
	f.put(t, instanceKey(oracleAddr), instance(oracleAddr, xdr.ContractExecutable{Type: xdr.ContractExecutableTypeContractExecutableWasm, WasmHash: &hash}))
	f.put(t, xdr.LedgerKey{Type: xdr.LedgerEntryTypeContractCode, ContractCode: &xdr.LedgerKeyContractCode{Hash: hash}}, codeEntry(hash, wasm))

	sac, sacAddr := contractAddr(t, 2)
	f.put(t, instanceKey(sacAddr), instance(sacAddr, xdr.ContractExecutable{Type: xdr.ContractExecutableTypeContractExecutableStellarAsset}))

	tampered, tamperedAddr := contractAddr(t, 3)
	badHash := xdr.Hash{9}
	f.put(t, instanceKey(tamperedAddr), instance(tamperedAddr, xdr.ContractExecutable{Type: xdr.ContractExecutableTypeContractExecutableWasm, WasmHash: &badHash}))
	f.put(t, xdr.LedgerKey{Type: xdr.LedgerEntryTypeContractCode, ContractCode: &xdr.LedgerKeyContractCode{Hash: badHash}}, codeEntry(badHash, wasm))

	missing, _ := contractAddr(t, 4)

	// A wasm contract whose code is a valid module with no contractspecv0
	// section: fetched and hash-checked, but publishing no interface.
	bare := []byte("\x00asm\x01\x00\x00\x00")
	bareHash := xdr.Hash(sha256.Sum256(bare))
	nospec, nospecAddr := contractAddr(t, 7)
	f.put(t, instanceKey(nospecAddr), instance(nospecAddr, xdr.ContractExecutable{Type: xdr.ContractExecutableTypeContractExecutableWasm, WasmHash: &bareHash}))
	f.put(t, xdr.LedgerKey{Type: xdr.LedgerEntryTypeContractCode, ContractCode: &xdr.LedgerKeyContractCode{Hash: bareHash}}, codeEntry(bareHash, bare))

	// A wasm contract whose code carries a contractspecv0 section that does
	// not decode as spec entries: fetched and hash-checked, but unreadable.
	unreadableCode := append([]byte("\x00asm\x01\x00\x00\x00\x00\x13\x0econtractspecv0"), 0xff, 0xff, 0xff, 0xff)
	unreadableHash := xdr.Hash(sha256.Sum256(unreadableCode))
	unreadable, unreadableAddr := contractAddr(t, 8)
	f.put(t, instanceKey(unreadableAddr), instance(unreadableAddr, xdr.ContractExecutable{Type: xdr.ContractExecutableTypeContractExecutableWasm, WasmHash: &unreadableHash}))
	f.put(t, xdr.LedgerKey{Type: xdr.LedgerEntryTypeContractCode, ContractCode: &xdr.LedgerKeyContractCode{Hash: unreadableHash}}, codeEntry(unreadableHash, unreadableCode))

	rpcErr, rpcErrAddr := contractAddr(t, 5)
	k, _ := xdr.MarshalBase64(instanceKey(rpcErrAddr))
	f.raw[k] = `{"jsonrpc":"2.0","id":1,"error":{"code":-32600,"message":"boom"}}`

	huge, hugeAddr := contractAddr(t, 6)
	k, _ = xdr.MarshalBase64(instanceKey(hugeAddr))
	f.raw[k] = `{"pad":"` + strings.Repeat("x", maxResponseBytes) + `"}`

	return f, map[string]string{"oracle": oracle, "sac": sac, "tampered": tampered, "missing": missing, "rpc_error": rpcErr, "huge": huge, "nospec": nospec, "unreadable": unreadable}
}

func TestRPCSpec(t *testing.T) {
	f, c := world(t)
	srv := httptest.NewServer(f)
	defer srv.Close()
	r := RPC{URL: srv.URL}
	ctx := context.Background()

	s, err := r.Spec(ctx, c["oracle"])
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Function("set_price"); !ok {
		t.Fatal("set_price not in the fetched spec")
	}

	tests := map[string]struct {
		contract string
		want     string
		is       error
	}{
		"sac":       {c["sac"], "does not run wasm", ErrNotWasm},
		"nospec":    {c["nospec"], "no contract spec section", ErrNoSpec},
		"tampered":  {c["tampered"], "does not hash to the instance's wasm hash", nil},
		"missing":   {c["missing"], "returned 0 entries", nil},
		"rpc_error": {c["rpc_error"], `rpc error: "boom"`, nil},
		"huge":      {c["huge"], "rpc response over", nil},
		"not_c":     {"GAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQDZ7H", "not a contract address", nil},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := r.Spec(ctx, tt.contract)
			if err == nil || !strings.Contains(err.Error(), tt.want) || (tt.is != nil && !errors.Is(err, tt.is)) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestRPCCancelled(t *testing.T) {
	f, c := world(t)
	srv := httptest.NewServer(f)
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (RPC{URL: srv.URL}).Spec(ctx, c["oracle"]); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func call(addr xdr.ScAddress, fn string, subs ...xdr.SorobanAuthorizedInvocation) xdr.SorobanAuthorizedInvocation {
	return xdr.SorobanAuthorizedInvocation{
		Function: xdr.SorobanAuthorizedFunction{
			Type:       xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeContractFn,
			ContractFn: &xdr.InvokeContractArgs{ContractAddress: addr, FunctionName: xdr.ScSymbol(fn)},
		},
		SubInvocations: subs,
	}
}

// TestFetchDegrades: one entry calling a readable contract, a SAC, an
// unreachable one and a spec-less one yields the one spec and a reason for
// each other, and never an overall error.
func TestFetchDegrades(t *testing.T) {
	f, c := world(t)
	srv := httptest.NewServer(f)
	defer srv.Close()
	addr := func(s string) xdr.ScAddress {
		raw, err := strkey.Decode(strkey.VersionByteContract, s)
		if err != nil {
			t.Fatal(err)
		}
		id := xdr.ContractId(raw)
		return xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeContract, ContractId: &id}
	}
	entry := xdr.SorobanAuthorizationEntry{RootInvocation: call(addr(c["oracle"]), "set_price",
		call(addr(c["sac"]), "transfer"), call(addr(c["missing"]), "f"), call(addr(c["oracle"]), "get_price"),
		call(addr(c["nospec"]), "g"), call(addr(c["unreadable"]), "h"))}

	if got := Contracts(entry); strings.Join(got, ",") != strings.Join([]string{c["oracle"], c["sac"], c["missing"], c["nospec"], c["unreadable"]}, ",") {
		t.Fatalf("Contracts = %v", got)
	}
	specs, errs := RPC{URL: srv.URL}.Fetch(context.Background(), entry)
	if len(specs) != 1 || specs[c["oracle"]].Len() != 10 {
		t.Fatalf("specs = %v", specs)
	}
	// Each reason is told apart with errors.Is: a SAC runs no wasm, a
	// spec-less module publishes no spec, a module whose spec does not decode
	// is malformed, and a missing contract is none of these.
	if len(errs) != 4 || !errors.Is(errs[c["sac"]], ErrNotWasm) || !errors.Is(errs[c["nospec"]], ErrNoSpec) ||
		!errors.Is(errs[c["unreadable"]], ErrMalformed) || errors.Is(errs[c["unreadable"]], ErrNoSpec) ||
		errs[c["missing"]] == nil || errors.Is(errs[c["missing"]], ErrNoSpec) || errors.Is(errs[c["missing"]], ErrNotWasm) ||
		errors.Is(errs[c["missing"]], ErrMalformed) {
		t.Fatalf("errs = %v", errs)
	}
	// The decode error is kept, not replaced by the sentinel's text.
	if msg := errs[c["unreadable"]].Error(); !strings.Contains(msg, "decode entry") || !strings.Contains(msg, c["unreadable"]) {
		t.Fatalf("unreadable spec error lost its detail: %q", msg)
	}
}

func TestContractsBounded(t *testing.T) {
	var subs []xdr.SorobanAuthorizedInvocation
	for i := 0; i < 200; i++ {
		_, a := contractAddr(t, byte(i))
		subs = append(subs, call(a, "f"))
	}
	_, root := contractAddr(t, 255)
	got := Contracts(xdr.SorobanAuthorizationEntry{RootInvocation: call(root, "f", subs...)})
	if len(got) != maxContracts {
		t.Fatalf("%d contracts, want the bound %d", len(got), maxContracts)
	}
}

// TestContractsSkipsEmptyAddresses: an address with its payload missing names
// no contract, and Contracts skips it rather than handing it to
// soroauth.FormatAddress, which panics on an account address with no key
// (see internal/scaddr).
func TestContractsSkipsEmptyAddresses(t *testing.T) {
	want, real := contractAddr(t, 1)
	noKey := xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeAccount, AccountId: &xdr.AccountId{Type: xdr.PublicKeyTypePublicKeyTypeEd25519}}
	noID := xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeContract}
	got := Contracts(xdr.SorobanAuthorizationEntry{RootInvocation: call(noKey, "f", call(noID, "g"), call(real, "h"))})
	if len(got) != 1 || got[0] != want {
		t.Fatalf("Contracts = %v, want [%s]", got, want)
	}
}
