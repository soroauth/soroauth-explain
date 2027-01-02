package explain

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/soroauth/soroauth-explain/spec"
	"github.com/stellar/go-stellar-sdk/xdr"
)

// substitutionCaveat is the part of explainNamed's note that tells a reader
// a spec's name may not describe the value beside it.
const substitutionCaveat = "a name may not describe the value beside it"

// recordedSpecs is the part of testdata/live/<run>.specs.json this test
// reads: which contract ran which wasm, and each wasm's spec section.
type recordedSpecs struct {
	Contracts map[string]struct {
		WasmSHA256 string `json:"wasm_sha256"`
		Error      string `json:"error"`
	} `json:"contracts"`
	Sections map[string]string `json:"sections"`
}

// TestSpecSubstitutedArgumentsStayPartial is the property behind the note
// explainNamed adds to every spec-named call. An authorization records the
// arguments its contract passed to require_auth_for_args, which "don't have
// to match the arguments of the contract invocation" (rs-soroban-sdk
// soroban-sdk/src/address.rs:243, cited in explainNamed), so a contract can
// authorize a list that fits its function's declared types while carrying
// other values, or the same values in other positions. Matches refuses a list
// whose types differ; it cannot refuse one whose types fit.
//
// For every function declared in every spec recorded from real traffic
// (testdata/live/testnet.specs.json and public.specs.json), the test builds
// a type-compatible argument list, then every variant of it that a type check
// cannot tell apart from the original: each pair of positions swapped where
// both values still fit, and each position given a different value of the
// same type. Every one of them must render partial (or lower), carry the
// substitution caveat, and never render decoded.
//
// What this cannot prove: that a spec's name describes the value beside it.
// No offline check can, which is exactly why a spec-named call is never
// decoded. The test shows the tool never claims otherwise; it does not, and
// cannot, show the names are right.
//
// The enumeration is deterministic (no math/rand, per the brief's section 5),
// so a failure reproduces exactly.
func TestSpecSubstitutedArgumentsStayPartial(t *testing.T) {
	for _, run := range []struct{ name, passphrase string }{
		{"testnet", testnetPassphrase},
		{"public", publicPassphrase},
	} {
		t.Run(run.name, func(t *testing.T) {
			raw, err := os.ReadFile("testdata/live/" + run.name + ".specs.json")
			if err != nil {
				t.Fatal(err)
			}
			var rec recordedSpecs
			if err := json.Unmarshal(raw, &rec); err != nil {
				t.Fatal(err)
			}
			// One contract per section: the lowest contract ID that ran it,
			// so the choice is stable.
			contractFor := map[string]string{}
			for c, lc := range rec.Contracts {
				if lc.Error != "" {
					continue
				}
				if prev, ok := contractFor[lc.WasmSHA256]; !ok || c < prev {
					contractFor[lc.WasmSHA256] = c
				}
			}
			hashes := make([]string, 0, len(rec.Sections))
			for h := range rec.Sections {
				hashes = append(hashes, h)
			}
			sort.Strings(hashes)
			if len(hashes) == 0 {
				t.Fatal("no recorded spec sections; the property was checked against nothing")
			}

			var totalFns, totalSwaps, totalSubs int
			for _, h := range hashes {
				contract, ok := contractFor[h]
				if !ok {
					continue
				}
				section, err := base64.StdEncoding.DecodeString(rec.Sections[h])
				if err != nil {
					t.Fatalf("section %s: %v", h, err)
				}
				s, err := spec.Parse(section)
				if err != nil {
					t.Fatalf("section %s: %v", h, err)
				}
				addr := mustAddr(t, contract)
				opts := []Option{WithNetwork(run.passphrase), WithSpecs(map[string]spec.Spec{contract: s})}

				var fns, swaps, subs int
				for _, name := range declaredFunctionNames(t, section) {
					declared, ok := s.Function(name)
					if !ok || !namesAny(declared) || !isPlainSymbol(name) {
						continue
					}
					base, ok := sampleArgs(declared, 0)
					if !ok {
						continue
					}
					if !declared.Matches(base) {
						t.Fatalf("%s %s: the generated list does not fit its own declaration", h[:12], name)
					}
					// A registered interface takes precedence over a spec;
					// its own tests cover it. Only the spec path is checked
					// here.
					if _, ok := registry.Lookup(name, base); ok {
						continue
					}
					fns++

					check := func(kind string, args []xdr.ScVal) {
						t.Helper()
						if !declared.Matches(args) {
							t.Fatalf("%s %s %s: variant does not fit the declaration", h[:12], name, kind)
						}
						exp := explainChecked(t, addressEntry(callInvocation(addr, name, args)), opts...)
						a := exp.Actions[0]
						if exp.Confidence == ConfidenceDecoded || a.Confidence == ConfidenceDecoded {
							t.Fatalf("%s %s %s: rendered decoded from a spec's names: %q", h[:12], name, kind, a.Summary)
						}
						if a.Confidence != Floor(a.Confidence, ConfidencePartial) {
							t.Fatalf("%s %s %s: action confidence %s is above partial", h[:12], name, kind, a.Confidence)
						}
						if !strings.HasSuffix(a.Summary, "named by the spec the contract publishes") {
							t.Fatalf("%s %s %s: the spec was not applied, so the property was not exercised: %q", h[:12], name, kind, a.Summary)
						}
						if !strings.Contains(strings.Join(exp.Unexplained, "\n"), substitutionCaveat) {
							t.Fatalf("%s %s %s: no substitution caveat in %q", h[:12], name, kind, exp.Unexplained)
						}
					}

					check("original", base)
					// Swaps: positions i and j exchange values, and both
					// still fit. A type check cannot tell this from base.
					for i := range base {
						for j := i + 1; j < len(base); j++ {
							swapped := append([]xdr.ScVal(nil), base...)
							swapped[i], swapped[j] = swapped[j], swapped[i]
							if sameXDR(t, base[i], base[j]) || !declared.Matches(swapped) {
								continue
							}
							swaps++
							check("swap "+strconv.Itoa(i)+","+strconv.Itoa(j), swapped)
						}
					}
					// Substitutions: one position takes a different value of
					// its declared type.
					alt, ok := sampleArgs(declared, 1)
					if !ok {
						continue
					}
					for i := range base {
						if sameXDR(t, base[i], alt[i]) {
							continue
						}
						substituted := append([]xdr.ScVal(nil), base...)
						substituted[i] = alt[i]
						if !declared.Matches(substituted) {
							continue
						}
						subs++
						check("substitute "+strconv.Itoa(i), substituted)
					}
				}
				t.Logf("spec %s (%s): %d functions checked, %d compatible swaps, %d compatible substitutions",
					h[:12], contract, fns, swaps, subs)
				totalFns += fns
				totalSwaps += swaps
				totalSubs += subs
			}
			t.Logf("%s: %d specs, %d functions, %d compatible swaps, %d compatible substitutions, none decoded",
				run.name, len(hashes), totalFns, totalSwaps, totalSubs)
			if totalFns == 0 || totalSwaps == 0 || totalSubs == 0 {
				t.Fatalf("the property was checked against %d functions, %d swaps, %d substitutions; each must be non-zero", totalFns, totalSwaps, totalSubs)
			}
		})
	}
}

// declaredFunctionNames lists the function names declared in a spec section,
// in declaration order and once each. spec.Spec offers lookup by name only;
// the order here keeps the test's enumeration, and its log, stable.
func declaredFunctionNames(t testing.TB, section []byte) []string {
	t.Helper()
	r := bytes.NewReader(section)
	var names []string
	seen := map[string]bool{}
	for r.Len() > 0 {
		var e xdr.ScSpecEntry
		if _, err := xdr.Unmarshal(r, &e); err != nil {
			t.Fatalf("decode spec entry: %v", err)
		}
		f, ok := e.GetFunctionV0()
		if !ok || seen[string(f.Name)] {
			continue
		}
		seen[string(f.Name)] = true
		names = append(names, string(f.Name))
	}
	return names
}

// sampleArgs builds an argument list that fits a declaration. variant picks
// which value of each type: values of the same type at different positions,
// or of different variants, differ wherever the type allows it, so a swap or
// substitution changes the bytes. It reports false for a declaration with a
// type no argument can have (a result).
func sampleArgs(f spec.Function, variant int) ([]xdr.ScVal, bool) {
	args := make([]xdr.ScVal, len(f.Inputs))
	for i, in := range f.Inputs {
		v, ok := sampleValue(in.Type, uint32(variant*len(f.Inputs)+i+1))
		if !ok {
			return nil, false
		}
		args[i] = v
	}
	return args, true
}

// sampleValue builds a value of a declared type, distinct for each n where
// the type has more than one value.
func sampleValue(t xdr.ScSpecTypeDef, n uint32) (xdr.ScVal, bool) {
	u64 := func(x uint32) *xdr.Uint64 { v := xdr.Uint64(x); return &v }
	i64 := func(x uint32) *xdr.Int64 { v := xdr.Int64(x); return &v }
	switch t.Type {
	case xdr.ScSpecTypeScSpecTypeVal, xdr.ScSpecTypeScSpecTypeUdt, xdr.ScSpecTypeScSpecTypeU32:
		// Val and user-defined types are not type-checked by Matches, so
		// any value fits; a u32 is the simplest.
		return u32Val(n), true
	case xdr.ScSpecTypeScSpecTypeBool:
		b := n%2 == 0
		return xdr.ScVal{Type: xdr.ScValTypeScvBool, B: &b}, true
	case xdr.ScSpecTypeScSpecTypeVoid:
		return xdr.ScVal{Type: xdr.ScValTypeScvVoid}, true
	case xdr.ScSpecTypeScSpecTypeError:
		c := xdr.Uint32(n)
		return xdr.ScVal{Type: xdr.ScValTypeScvError, Error: &xdr.ScError{Type: xdr.ScErrorTypeSceContract, ContractCode: &c}}, true
	case xdr.ScSpecTypeScSpecTypeI32:
		v := xdr.Int32(n)
		return xdr.ScVal{Type: xdr.ScValTypeScvI32, I32: &v}, true
	case xdr.ScSpecTypeScSpecTypeU64:
		return xdr.ScVal{Type: xdr.ScValTypeScvU64, U64: u64(n)}, true
	case xdr.ScSpecTypeScSpecTypeI64:
		return xdr.ScVal{Type: xdr.ScValTypeScvI64, I64: i64(n)}, true
	case xdr.ScSpecTypeScSpecTypeTimepoint:
		v := xdr.TimePoint(n)
		return xdr.ScVal{Type: xdr.ScValTypeScvTimepoint, Timepoint: &v}, true
	case xdr.ScSpecTypeScSpecTypeDuration:
		v := xdr.Duration(n)
		return xdr.ScVal{Type: xdr.ScValTypeScvDuration, Duration: &v}, true
	case xdr.ScSpecTypeScSpecTypeU128:
		return xdr.ScVal{Type: xdr.ScValTypeScvU128, U128: &xdr.UInt128Parts{Lo: xdr.Uint64(n)}}, true
	case xdr.ScSpecTypeScSpecTypeI128:
		return i128Val(int64(n)), true
	case xdr.ScSpecTypeScSpecTypeU256:
		return xdr.ScVal{Type: xdr.ScValTypeScvU256, U256: &xdr.UInt256Parts{LoLo: xdr.Uint64(n)}}, true
	case xdr.ScSpecTypeScSpecTypeI256:
		return xdr.ScVal{Type: xdr.ScValTypeScvI256, I256: &xdr.Int256Parts{LoLo: xdr.Uint64(n)}}, true
	case xdr.ScSpecTypeScSpecTypeBytes:
		b := xdr.ScBytes{byte(n)}
		return xdr.ScVal{Type: xdr.ScValTypeScvBytes, Bytes: &b}, true
	case xdr.ScSpecTypeScSpecTypeBytesN:
		if t.BytesN == nil {
			return xdr.ScVal{}, false
		}
		b := make(xdr.ScBytes, t.BytesN.N)
		if len(b) > 0 {
			b[0] = byte(n)
		}
		return xdr.ScVal{Type: xdr.ScValTypeScvBytes, Bytes: &b}, true
	case xdr.ScSpecTypeScSpecTypeString:
		s := xdr.ScString("s" + strconv.FormatUint(uint64(n), 10))
		return xdr.ScVal{Type: xdr.ScValTypeScvString, Str: &s}, true
	case xdr.ScSpecTypeScSpecTypeSymbol:
		return symVal("s" + strconv.FormatUint(uint64(n), 10)), true
	case xdr.ScSpecTypeScSpecTypeAddress, xdr.ScSpecTypeScSpecTypeMuxedAddress:
		var key [32]byte
		key[0], key[1] = 0x5e, byte(n)
		return addrVal(accountAddress(key)), true
	case xdr.ScSpecTypeScSpecTypeOption:
		// An option fits void or its inner type; void is the value every
		// option shares, so substitute the inner value where there is one.
		if t.Option == nil || n%2 == 1 {
			return xdr.ScVal{Type: xdr.ScValTypeScvVoid}, true
		}
		return sampleValue(t.Option.ValueType, n)
	case xdr.ScSpecTypeScSpecTypeVec, xdr.ScSpecTypeScSpecTypeTuple:
		// Matches checks a vector one level deep; its elements are free.
		vec := xdr.ScVec{u32Val(n)}
		p := &vec
		return xdr.ScVal{Type: xdr.ScValTypeScvVec, Vec: &p}, true
	case xdr.ScSpecTypeScSpecTypeMap:
		m := xdr.ScMap{{Key: symVal("k"), Val: u32Val(n)}}
		p := &m
		return xdr.ScVal{Type: xdr.ScValTypeScvMap, Map: &p}, true
	case xdr.ScSpecTypeScSpecTypeResult:
		return xdr.ScVal{}, false
	}
	return xdr.ScVal{}, false
}

func sameXDR(t testing.TB, a, b xdr.ScVal) bool {
	t.Helper()
	ab, err := a.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	bb, err := b.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Equal(ab, bb)
}
