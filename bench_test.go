package explain_test

// Benchmarks for Explain and the renderers: over the committed snapshot
// corpus (backlog item 132), and over built entries that sit exactly on
// DefaultMaxNodes or DefaultMaxDepth (backlog item 131).
//
// They run only with -bench, so they add nothing to the ordinary suite or to
// a pull request's checks. TestBenchmarkInputsSitOnTheLimits, which does run
// in the ordinary suite, proves each limit input is exactly at its limit: one
// more node or level is refused. Without it a change to either constant
// would leave these benchmarks measuring something smaller than the limits,
// and nothing would say so.
//
// Run them with:
//
//	go test -run '^$' -bench . -benchmem .
//
// Figures are recorded in docs/BENCHMARKS.md with their date and machine.

import (
	"errors"
	"testing"

	explain "github.com/soroauth/soroauth-explain"
	"github.com/soroauth/soroauth-explain/internal/snapshot"
	"github.com/soroauth/soroauth-explain/render"
	"github.com/stellar/go-stellar-sdk/xdr"
)

func benchAccount() xdr.ScAddress {
	k := xdr.Uint256{0x01, 0x5e}
	return xdr.ScAddress{
		Type:      xdr.ScAddressTypeScAddressTypeAccount,
		AccountId: &xdr.AccountId{Type: xdr.PublicKeyTypePublicKeyTypeEd25519, Ed25519: &k},
	}
}

func benchContract() xdr.ScAddress {
	id := xdr.ContractId{0xbe, 0x7c}
	return xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeContract, ContractId: &id}
}

func benchU32(n uint32) xdr.ScVal {
	u := xdr.Uint32(n)
	return xdr.ScVal{Type: xdr.ScValTypeScvU32, U32: &u}
}

// benchNested is a value levels deep: a u32 inside levels-1 vectors.
func benchNested(levels int) xdr.ScVal {
	v := benchU32(0)
	for i := 1; i < levels; i++ {
		vec := xdr.ScVec{v}
		p := &vec
		v = xdr.ScVal{Type: xdr.ScValTypeScvVec, Vec: &p}
	}
	return v
}

// benchEntry is an address-credentials entry whose root calls an unknown
// function, so every argument is rendered raw and every action is opaque:
// the path that renders the most text per node.
func benchEntry(args []xdr.ScVal) xdr.SorobanAuthorizationEntry {
	creds := xdr.SorobanAddressCredentials{
		Address:                   benchAccount(),
		Nonce:                     7,
		SignatureExpirationLedger: 1000,
		Signature:                 xdr.ScVal{Type: xdr.ScValTypeScvVoid},
	}
	root := xdr.SorobanAuthorizedInvocation{
		Function: xdr.SorobanAuthorizedFunction{
			Type: xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeContractFn,
			ContractFn: &xdr.InvokeContractArgs{
				ContractAddress: benchContract(),
				FunctionName:    "bench",
				Args:            args,
			},
		},
	}
	return xdr.SorobanAuthorizationEntry{
		Credentials:    xdr.SorobanCredentials{Type: xdr.SorobanCredentialsTypeSorobanCredentialsAddress, Address: &creds},
		RootInvocation: root,
	}
}

func benchArgs(n int) []xdr.ScVal {
	args := make([]xdr.ScVal, n)
	for i := range args {
		args[i] = benchU32(uint32(i))
	}
	return args
}

// limitCase is a built entry at a limit, and the same entry one step past it.
type limitCase struct {
	name      string
	at, past  xdr.SorobanAuthorizationEntry
	wantLimit error
}

// limitCases sit exactly on each limit. Nodes are the root invocation and
// each argument value (scval.go, DefaultMaxNodes); depth counts the
// invocation as 1 and each vector level inside an argument as one more.
func limitCases() []limitCase {
	return []limitCase{
		{
			// 1 invocation + 1023 arguments = 1024 nodes.
			name:      "wide_args",
			at:        benchEntry(benchArgs(explain.DefaultMaxNodes - 1)),
			past:      benchEntry(benchArgs(explain.DefaultMaxNodes)),
			wantLimit: explain.ErrNodeLimit,
		},
		{
			// The invocation at depth 1 and its one argument reaching depth 32.
			name:      "deep_arg",
			at:        benchEntry([]xdr.ScVal{benchNested(explain.DefaultMaxDepth - 1)}),
			past:      benchEntry([]xdr.ScVal{benchNested(explain.DefaultMaxDepth)}),
			wantLimit: explain.ErrDepthLimit,
		},
	}
}

func TestBenchmarkInputsSitOnTheLimits(t *testing.T) {
	for _, c := range limitCases() {
		t.Run(c.name, func(t *testing.T) {
			if _, err := explain.Explain(c.at); err != nil {
				t.Fatalf("the input at the limit is refused: %v", err)
			}
			if _, err := explain.Explain(c.past); !errors.Is(err, c.wantLimit) {
				t.Fatalf("one step past the limit: err = %v, want %v", err, c.wantLimit)
			}
		})
	}
}

func BenchmarkExplainAtLimits(b *testing.B) {
	for _, c := range limitCases() {
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := explain.Explain(c.at); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkRenderAtLimits renders each limit input, and reports the size of
// the output, so a rendering that grows faster than the input is visible.
func BenchmarkRenderAtLimits(b *testing.B) {
	for _, c := range limitCases() {
		exp, err := explain.Explain(c.at)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(c.name+"/text", func(b *testing.B) {
			b.ReportAllocs()
			var n int
			for b.Loop() {
				n = len(render.Text(exp))
			}
			b.ReportMetric(float64(n), "out-bytes")
		})
		b.Run(c.name+"/json", func(b *testing.B) {
			b.ReportAllocs()
			var n int
			for b.Loop() {
				out, err := render.JSON(exp)
				if err != nil {
					b.Fatal(err)
				}
				n = len(out)
			}
			b.ReportMetric(float64(n), "out-bytes")
		})
	}
}

// corpusCase is one snapshot input that decodes as an authorization entry
// and that Explain accepts, with the options its snapshot is rendered with.
type corpusCase struct {
	entry xdr.SorobanAuthorizationEntry
	opts  []explain.Option
}

func loadCorpus(b *testing.B) []corpusCase {
	b.Helper()
	entries, err := snapshot.LoadEntries(entriesDir)
	if err != nil {
		b.Fatal(err)
	}
	var out []corpusCase
	for _, e := range entries {
		if e.EntryXDR == "" {
			continue
		}
		var entry xdr.SorobanAuthorizationEntry
		if err := xdr.SafeUnmarshalBase64(e.EntryXDR, &entry); err != nil {
			b.Fatalf("%s: %v", e.Name, err)
		}
		assets, err := snapshot.ParseAssets(e.Assets)
		if err != nil {
			b.Fatalf("%s: %v", e.Name, err)
		}
		specs, err := snapshot.ParseSpecs(e.Specs)
		if err != nil {
			b.Fatalf("%s: %v", e.Name, err)
		}
		opts := []explain.Option{explain.WithNetwork(e.NetworkPassphrase), explain.WithAssets(assets...), explain.WithSpecs(specs)}
		if _, err := explain.Explain(entry, opts...); err != nil {
			continue // a refusal case: its cost is the refusal, not a rendering
		}
		out = append(out, corpusCase{entry: entry, opts: opts})
	}
	if len(out) == 0 {
		b.Fatal("no corpus entries")
	}
	return out
}

// BenchmarkCorpus measures one pass over every accepted authorization entry
// in testdata/entries: Explain, then each renderer over the results.
func BenchmarkCorpus(b *testing.B) {
	corpus := loadCorpus(b)
	exps := make([]explain.Explanation, len(corpus))
	for i, c := range corpus {
		exps[i], _ = explain.Explain(c.entry, c.opts...)
	}
	b.Run("explain", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			for _, c := range corpus {
				if _, err := explain.Explain(c.entry, c.opts...); err != nil {
					b.Fatal(err)
				}
			}
		}
		b.ReportMetric(float64(len(corpus)), "entries")
	})
	b.Run("text", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			for i := range exps {
				_ = render.Text(exps[i])
			}
		}
	})
	b.Run("json", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			for i := range exps {
				if _, err := render.JSON(exps[i]); err != nil {
					b.Fatal(err)
				}
			}
		}
	})
}
