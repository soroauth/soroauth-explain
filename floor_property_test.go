package explain

import (
	"crypto/sha256"
	"encoding/binary"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/stellar/go-stellar-sdk/xdr"
)

// This file is the property test for the confidence floor (issue #19,
// docs/ISSUE_BACKLOG.md item 130). It builds invocation trees from a byte
// stream, with known and unknown calls mixed at every depth, and checks every
// explanation against a model computed independently of explain.go: the
// generator knows what it built, so it knows what confidence each node must
// carry and which caveat each node must add to Unexplained.
//
// The byte streams come from SHA-256 over a counter, not from math/rand
// (brief section 5): the same seed always builds the same tree, so a failure
// names a seed that reproduces it. The same generator backs
// FuzzConfidenceFloorTrees, whose search is run on demand with
// `go test -run '^$' -fuzz FuzzConfidenceFloorTrees .`.

// propSeeds is the number of generated trees TestConfidenceFloorProperty
// checks in the ordinary suite. Measured on 2026-12-17: 2,000 trees run in
// well under a second.
const propSeeds = 2000

// Bounds on the generated trees. They keep every tree far inside
// DefaultMaxDepth (32) and DefaultMaxNodes (1024), so a limit refusal never
// stands in for a confidence result here; the limits have their own tests.
const (
	propMaxDepth    = 5
	propMaxChildren = 3
	propMaxNodes    = 40
)

// Caveat markers: a phrase each kind of non-decoded node adds to
// Unexplained, taken from the note text in explain.go. The model counts how
// many of each the tree must produce.
const (
	markOpaqueCall   = "is not interpreted by this library"
	markSignature    = "a matching signature does not show"
	markNoNetwork    = "No network passphrase was given"
	markNotOnNetwork = "is not identified on this network"
	markConstructor  = "Constructor arguments:"
)

// propKind is one kind of node the generator can build.
type propKind int

const (
	propUnknownCall   propKind = iota // unknown function on a non-SAC contract
	propUnknownOnSAC                  // unknown function on the native SAC
	propSACTransfer                   // SEP-41 transfer on the native SAC
	propTokenTransfer                 // SEP-41 transfer on a non-SAC contract
	propWrongArity                    // "transfer" with two arguments
	propCreateV1                      // create contract, no constructor
	propCreateV2Args                  // create contract, one constructor argument
	propDeploySAC                     // deploy the native asset's SAC
	propKinds
)

// propNode is the model of one generated invocation.
type propNode struct {
	kind propKind
	subs []*propNode
}

// byteStream hands out bytes from a SHA-256 chain over a seed. It never runs
// out, and the same seed always gives the same bytes.
type byteStream struct {
	seed    []byte
	counter uint64
	buf     []byte
}

func newByteStream(seed []byte) *byteStream {
	return &byteStream{seed: append([]byte(nil), seed...)}
}

func (s *byteStream) next() byte {
	if len(s.buf) == 0 {
		h := sha256.New()
		h.Write(s.seed)
		var c [8]byte
		binary.BigEndian.PutUint64(c[:], s.counter)
		h.Write(c[:])
		s.counter++
		s.buf = h.Sum(nil)
	}
	b := s.buf[0]
	s.buf = s.buf[1:]
	return b
}

// propCase is one generated entry and the options it is explained with.
type propCase struct {
	root    *propNode
	nodes   int
	network bool
	arm     int // 0 address, 1 address with delegates, 2 source account
}

func genPropCase(s *byteStream) propCase {
	c := propCase{network: s.next()%4 != 0, arm: int(s.next() % 3)}
	c.root = genPropNode(s, 1, &c.nodes)
	return c
}

func genPropNode(s *byteStream, depth int, count *int) *propNode {
	*count++
	n := &propNode{kind: propKind(int(s.next()) % int(propKinds))}
	if depth >= propMaxDepth {
		return n
	}
	children := int(s.next()) % (propMaxChildren + 1)
	for i := 0; i < children && *count < propMaxNodes; i++ {
		n.subs = append(n.subs, genPropNode(s, depth+1, count))
	}
	return n
}

// own is the confidence the model assigns to a node by itself, before its
// sub-invocations are floored in. It is written from the honesty boundary,
// not from explain.go: only a transfer on a SAC derived on the given network,
// and protocol-defined contract creation without constructor arguments, are
// decoded.
func (n *propNode) own(network bool) Confidence {
	switch n.kind {
	case propSACTransfer:
		if network {
			return ConfidenceDecoded
		}
		return ConfidencePartial
	case propTokenTransfer, propCreateV2Args:
		return ConfidencePartial
	case propCreateV1, propDeploySAC:
		return ConfidenceDecoded
	}
	return ConfidenceOpaque
}

// want is the floor of a node and everything beneath it.
func (n *propNode) want(network bool) Confidence {
	c := n.own(network)
	for _, s := range n.subs {
		c = Floor(c, s.want(network))
	}
	return c
}

// marks adds the caveats this node and everything beneath it must produce.
func (n *propNode) marks(network bool, into map[string]int) {
	switch n.kind {
	case propUnknownCall, propUnknownOnSAC, propWrongArity:
		into[markOpaqueCall]++
	case propSACTransfer:
		if !network {
			into[markSignature]++
			into[markNoNetwork]++
		}
	case propTokenTransfer:
		into[markSignature]++
		if network {
			into[markNotOnNetwork]++
		} else {
			into[markNoNetwork]++
		}
	case propCreateV2Args:
		into[markConstructor]++
	}
	for _, s := range n.subs {
		s.marks(network, into)
	}
}

// build turns the model into XDR.
func (n *propNode) build(t testing.TB, nativeSAC xdr.ScAddress) xdr.SorobanAuthorizedInvocation {
	t.Helper()
	token := contractAddress([32]byte{0xc1})
	var inv xdr.SorobanAuthorizedInvocation
	switch n.kind {
	case propUnknownCall:
		inv = callInvocation(contractAddress(testContractKey), "do_thing", []xdr.ScVal{u32Val(7), i128Val(5)})
	case propUnknownOnSAC:
		inv = callInvocation(nativeSAC, "do_thing", []xdr.ScVal{u32Val(7)})
	case propSACTransfer:
		inv = callInvocation(nativeSAC, "transfer", transferArgs())
	case propTokenTransfer:
		inv = callInvocation(token, "transfer", transferArgs())
	case propWrongArity:
		inv = callInvocation(nativeSAC, "transfer", transferArgs()[:2])
	case propCreateV1:
		inv = createInvocation(accountAddress(testAccountKey), nil)
	case propCreateV2Args:
		inv = createInvocation(accountAddress(testAccountKey), []xdr.ScVal{u32Val(1)})
	case propDeploySAC:
		inv = deploySACInvocation(xdr.MustNewNativeAsset())
	default:
		t.Fatalf("unknown generated kind %d", n.kind)
	}
	for _, s := range n.subs {
		inv.SubInvocations = append(inv.SubInvocations, s.build(t, nativeSAC))
	}
	return inv
}

func (c propCase) entry(t testing.TB, nativeSAC xdr.ScAddress) xdr.SorobanAuthorizationEntry {
	t.Helper()
	root := c.root.build(t, nativeSAC)
	switch c.arm {
	case 1:
		return delegatesEntry(root)
	case 2:
		return sourceAccountEntry(root)
	}
	return addressEntry(root)
}

func (c propCase) options() []Option {
	if c.network {
		return []Option{WithNetwork(testnetPassphrase)}
	}
	return nil
}

// checkPropCase explains one generated case and checks it against the model.
func checkPropCase(t testing.TB, c propCase, nativeSAC xdr.ScAddress) {
	t.Helper()
	entry := c.entry(t, nativeSAC)
	// explainChecked asserts the entry is not mutated and checkInvariants:
	// every level is the floor of its nodes, and nothing non-decoded is
	// without a caveat.
	exp := explainChecked(t, entry, c.options()...)

	// Every action node carries exactly the model's floor for its subtree.
	if len(exp.Actions) != 1 {
		t.Fatalf("%d root actions, want 1", len(exp.Actions))
	}
	checkPropAction(t, exp.Actions[0], c.root, c.network, "root")

	want := c.root.want(c.network)
	if exp.Confidence != want {
		t.Fatalf("explanation confidence = %s, model floor = %s", exp.Confidence, want)
	}

	// Every delegate, at every depth, carries the entry's confidence and
	// caveats: it signs the same payload.
	var walk func([]Explanation, string)
	walk = func(ds []Explanation, path string) {
		for i, d := range ds {
			p := path + "/" + d.Subject
			if d.Confidence != want {
				t.Errorf("delegate %d at %s is %s, payload floor is %s", i, p, d.Confidence, want)
			}
			if !reflect.DeepEqual(d.Unexplained, exp.Unexplained) {
				t.Errorf("delegate %d at %s has different caveats from its payload", i, p)
			}
			walk(d.Delegates, p)
		}
	}
	walk(exp.Delegates, "")
	if c.arm == 1 && len(exp.Delegates) == 0 {
		t.Fatal("delegates entry explained with no delegates")
	}

	// Unexplained is empty exactly when the explanation is decoded: a
	// decoded explanation with a caveat would be a warning box over a claim
	// the tool says is certain.
	if (want == ConfidenceDecoded) != (len(exp.Unexplained) == 0) {
		t.Fatalf("confidence %s with %d caveats: %q", want, len(exp.Unexplained), exp.Unexplained)
	}

	// Each non-decoded node adds its own caveat; none is dropped and none is
	// invented.
	wantMarks := map[string]int{}
	c.root.marks(c.network, wantMarks)
	for _, m := range []string{markOpaqueCall, markSignature, markNoNetwork, markNotOnNetwork, markConstructor} {
		got := 0
		for _, note := range exp.Unexplained {
			if strings.Contains(note, m) {
				got++
			}
		}
		if got != wantMarks[m] {
			t.Errorf("%d caveats contain %q, model wants %d; caveats: %q", got, m, wantMarks[m], exp.Unexplained)
		}
	}

	// Same entry, same options: the same explanation.
	again, err := Explain(entry, c.options()...)
	if err != nil {
		t.Fatalf("second Explain: %v", err)
	}
	if !reflect.DeepEqual(exp, again) {
		t.Fatal("explaining the same entry twice gave different results")
	}
}

func checkPropAction(t testing.TB, a Action, n *propNode, network bool, path string) {
	t.Helper()
	if want := n.want(network); a.Confidence != want {
		t.Errorf("action at %s (%q) is %s, model floor is %s", path, a.Summary, a.Confidence, want)
	}
	if len(a.Sub) != len(n.subs) {
		t.Fatalf("action at %s has %d sub-actions, model has %d", path, len(a.Sub), len(n.subs))
	}
	for i := range a.Sub {
		checkPropAction(t, a.Sub[i], n.subs[i], network, path+"/"+strconv.Itoa(i))
	}
}

func propSeed(i int) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(i))
	return b[:]
}

// TestConfidenceFloorProperty checks propSeeds generated trees against the
// model. A failing seed is named in the subtest, and rebuilding it is
// deterministic.
func TestConfidenceFloorProperty(t *testing.T) {
	nativeSAC := sacAddress(t, xdr.MustNewNativeAsset(), testnetPassphrase)
	stats := map[Confidence]int{}
	kinds := make([]int, propKinds)
	maxNodes := 0
	for i := 0; i < propSeeds; i++ {
		c := genPropCase(newByteStream(propSeed(i)))
		stats[c.root.want(c.network)]++
		var count func(*propNode)
		count = func(n *propNode) {
			kinds[n.kind]++
			for _, s := range n.subs {
				count(s)
			}
		}
		count(c.root)
		if c.nodes > maxNodes {
			maxNodes = c.nodes
		}
		ok := t.Run("seed_"+strconv.Itoa(i), func(t *testing.T) { checkPropCase(t, c, nativeSAC) })
		if !ok {
			// One reproducible failure is more useful than 2,000 copies.
			t.Fatalf("seed %d failed; rerun with -run 'TestConfidenceFloorProperty/seed_%d$' -v", i, i)
		}
	}

	// The generator must actually reach every outcome and every kind, or
	// the property is vacuous for the ones it misses.
	for _, conf := range []Confidence{ConfidenceDecoded, ConfidencePartial, ConfidenceOpaque} {
		if stats[conf] == 0 {
			t.Errorf("no generated tree floors to %s", conf)
		}
	}
	for k, n := range kinds {
		if n == 0 {
			t.Errorf("generator never built kind %d", k)
		}
	}
	t.Logf("%d trees: %d decoded, %d partial, %d opaque; largest %d nodes; nodes per kind %v",
		propSeeds, stats[ConfidenceDecoded], stats[ConfidencePartial], stats[ConfidenceOpaque], maxNodes, kinds)
}

// FuzzConfidenceFloorTrees searches for a tree the model and Explain disagree
// on. Its input is a seed for the generator, so every input builds a valid
// tree and the search spends no time on bytes that fail to decode. The seeds
// below run in the ordinary suite; the search runs only when asked for.
func FuzzConfidenceFloorTrees(f *testing.F) {
	for i := 0; i < 8; i++ {
		f.Add(propSeed(i))
	}
	nativeSAC := sacAddress(f, xdr.MustNewNativeAsset(), testnetPassphrase)
	f.Fuzz(func(t *testing.T, seed []byte) {
		checkPropCase(t, genPropCase(newByteStream(seed)), nativeSAC)
	})
}
