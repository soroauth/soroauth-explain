package explain

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"

	soroauth "github.com/soroauth/soroauth-go"
	"github.com/stellar/go-stellar-sdk/xdr"
)

// The decode bounds FuzzExplain applies before Explain sees an entry. They
// are the CLI's (cmd/soroauth-explain/explain.go maxDecodeDepth and
// maxDecodeBytes), restated here because a test in this package cannot
// import package main. Explain is only ever handed what such a decode
// produces, so fuzzing beneath these bounds is fuzzing the real input space.
const (
	fuzzDecodeDepth = 64
	fuzzDecodeBytes = 1 << 20
)

// fuzzTightDepth and fuzzTightNodes are deliberately small limits, so that
// ordinary-sized inputs reach the depth and node refusal paths too.
const (
	fuzzTightDepth = 3
	fuzzTightNodes = 12
)

// fuzzSeeds returns the raw XDR of every committed snapshot input. Each is
// added to the corpus by name, so the ordinary suite runs every one.
func fuzzSeeds(t testing.TB) map[string][]byte {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("testdata", "entries", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no seed entries in testdata/entries")
	}
	seeds := make(map[string][]byte, len(files))
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var e struct {
			EntryXDR string `json:"entry_xdr"`
		}
		if err := json.Unmarshal(raw, &e); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if e.EntryXDR == "" {
			// A transaction envelope case (envelope_xdr): not an
			// authorization entry, so not a seed for Explain.
			continue
		}
		b, err := base64.StdEncoding.DecodeString(e.EntryXDR)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		seeds[filepath.Base(f)] = b
	}
	return seeds
}

// TestFuzzSeedsConsumed proves the seed corpus is read (brief section 11.5):
// every committed input decodes, and the invariants FuzzExplain asserts hold
// for each one, named in -v output.
func TestFuzzSeedsConsumed(t *testing.T) {
	for name, b := range fuzzSeeds(t) {
		t.Run(name, func(t *testing.T) {
			entry, ok := fuzzDecode(b)
			if !ok {
				t.Fatal("seed does not decode within the CLI's bounds")
			}
			checkFuzzedEntry(t, entry)
		})
	}
}

// FuzzExplain walks attacker-shaped entries through Explain. Any byte string
// that decodes as an authorization entry within the CLI's bounds must:
//
//   - never panic;
//   - leave the caller's entry unchanged;
//   - either be refused with an error, or produce an explanation that stays
//     within the depth and node limits it was given, whose confidence is the
//     floor of its nodes at every level, whose non-decoded levels all say why
//     (checkInvariants), and which is the same when explained again.
//
// Each input is explained twice: with the default limits, and with small
// ones so the refusal paths are reached by small inputs too.
//
// Seeds run in the ordinary suite; the search runs in ci-extra.yml on push
// to main, never on a pull request (brief section 11.7).
func FuzzExplain(f *testing.F) {
	seeds := fuzzSeeds(f)
	names := make([]string, 0, len(seeds))
	for n := range seeds {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		f.Add(seeds[n])
	}
	f.Add(decodedOverOpaqueSeed(f))
	f.Fuzz(func(t *testing.T, b []byte) {
		entry, ok := fuzzDecode(b)
		if !ok {
			return
		}
		checkFuzzedEntry(t, entry)
	})
}

// decodedOverOpaqueSeed is a decoded native-asset transfer whose
// sub-invocation is an unknown function. No committed input has a decoded
// parent over a less-confident child, and without one the seeds cannot tell
// whether a child's confidence is floored into its parent's: removing that
// Floor in explainInvocation passed every file seed and a 60-second search.
func decodedOverOpaqueSeed(t testing.TB) []byte {
	t.Helper()
	native, err := SACContractID(xdr.MustNewNativeAsset(), "Test SDF Network ; September 2015")
	if err != nil {
		t.Fatal(err)
	}
	sac, err := soroauth.ParseAddress(native)
	if err != nil {
		t.Fatal(err)
	}
	other := contractAddress(testContractKey)
	from, to := accountAddress(delegateKeyA), accountAddress(delegateKeyB)
	root := callInvocation(sac, "transfer", []xdr.ScVal{addrVal(from), addrVal(to), i128Val(1000000000)},
		callInvocation(other, "do_thing", []xdr.ScVal{i128Val(1)}))
	b, err := addressEntry(root).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fuzzDecode decodes b as the CLI would: length first, then XDR under a
// depth bound.
func fuzzDecode(b []byte) (xdr.SorobanAuthorizationEntry, bool) {
	var entry xdr.SorobanAuthorizationEntry
	if len(b) == 0 || len(b) > fuzzDecodeBytes {
		return entry, false
	}
	enc := base64.StdEncoding.EncodeToString(b)
	if err := xdr.SafeUnmarshalBase64WithOptions(enc, &entry, xdr.DecodeOptions{MaxDepth: fuzzDecodeDepth}); err != nil {
		return entry, false
	}
	return entry, true
}

func checkFuzzedEntry(t *testing.T, entry xdr.SorobanAuthorizationEntry) {
	t.Helper()
	before, err := entry.MarshalBinary()
	if err != nil {
		// Decoded XDR always re-encodes; if not, the decoder and encoder
		// disagree, and nothing below would mean anything.
		t.Fatalf("decoded entry does not re-encode: %v", err)
	}
	usdc := xdr.MustNewCreditAsset("USDC", "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5")

	for _, lim := range []struct {
		name         string
		depth, nodes int
	}{
		{"default", DefaultMaxDepth, DefaultMaxNodes},
		{"tight", fuzzTightDepth, fuzzTightNodes},
	} {
		opts := []Option{
			WithNetwork("Test SDF Network ; September 2015"),
			WithAssets(usdc),
			WithMaxDepth(lim.depth),
			WithMaxNodes(lim.nodes),
		}
		exp, err := Explain(entry, opts...)

		after, merr := entry.MarshalBinary()
		if merr != nil || !bytes.Equal(before, after) {
			t.Fatalf("%s limits: Explain modified the caller's entry", lim.name)
		}
		if err != nil {
			// A refusal is a correct answer. It must be repeatable.
			if _, again := Explain(entry, opts...); again == nil || again.Error() != err.Error() {
				t.Fatalf("%s limits: refusal %q is not repeatable (second call: %v)", lim.name, err, again)
			}
			continue
		}

		checkInvariants(t, exp)
		checkWithinLimits(t, lim.name, exp, lim.depth, lim.nodes)

		again, err := Explain(entry, opts...)
		if err != nil {
			t.Fatalf("%s limits: second Explain refused what the first explained: %v", lim.name, err)
		}
		if !reflect.DeepEqual(exp, again) {
			t.Fatalf("%s limits: Explain is not deterministic for this entry", lim.name)
		}
	}
}

// checkWithinLimits asserts an explanation is no larger than the limits it
// was produced under. Every invocation and every delegate node is charged to
// the same budget, so together they cannot exceed maxNodes, and neither tree
// can nest past maxDepth.
func checkWithinLimits(t *testing.T, which string, exp Explanation, maxDepth, maxNodes int) {
	t.Helper()
	actions, actionDepth := 0, 0
	for _, a := range exp.Actions {
		n, d := actionSize(a, 1)
		actions += n
		actionDepth = max(actionDepth, d)
	}
	delegates, delegateDepth := delegateSize(exp.Delegates, 1)
	if actionDepth > maxDepth {
		t.Errorf("%s limits: action tree nests %d deep, limit %d", which, actionDepth, maxDepth)
	}
	if delegateDepth > maxDepth {
		t.Errorf("%s limits: delegate tree nests %d deep, limit %d", which, delegateDepth, maxDepth)
	}
	if actions+delegates > maxNodes {
		t.Errorf("%s limits: %d actions and %d delegates exceed the %d-node limit", which, actions, delegates, maxNodes)
	}
}

func actionSize(a Action, depth int) (nodes, deepest int) {
	nodes, deepest = 1, depth
	for _, s := range a.Sub {
		n, d := actionSize(s, depth+1)
		nodes += n
		deepest = max(deepest, d)
	}
	return nodes, deepest
}

func delegateSize(ds []Explanation, depth int) (nodes, deepest int) {
	for _, d := range ds {
		n, dd := delegateSize(d.Delegates, depth+1)
		nodes += 1 + n
		deepest = max(deepest, depth, dd)
	}
	return nodes, deepest
}
