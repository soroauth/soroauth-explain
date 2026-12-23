package spec

import (
	"bytes"
	"errors"
	"testing"

	"github.com/stellar/go-stellar-sdk/xdr"
)

// The fuzz targets below search the two functions in this package that read
// bytes a contract deployer chose: Section walks the wasm module and Parse
// decodes the spec section's XDR. Their seeds run in the ordinary
// `go test ./...`; the search runs in ci-extra.yml, never on a pull request
// (brief section 11.7).

// wasmSeeds are the inputs the table tests already prove, plus the real
// contract, so the search starts from every shape the walker is known to
// handle.
func wasmSeeds(tb testing.TB) [][]byte {
	tb.Helper()
	spec := specBytes(tb, fn("f", in("a", xdr.ScSpecTypeScSpecTypeU32)))
	return [][]byte{
		loadOracle(tb),
		module(custom("other", []byte{1, 2, 3}), []byte{1, 1, 0}, custom(SectionName, spec)),
		module(custom(SectionName, spec), custom(SectionName, specBytes(tb, fn("g")))),
		nil,
		[]byte("\x00ASM\x01\x00\x00\x00"),
		module(),
		module(custom("contractmetav0", []byte{1})),
		module([]byte{0, 0x80}),
		module([]byte{0, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01}),
		module([]byte{0, 0xff, 0xff, 0xff, 0xff, 0x7f}),
		module([]byte{0, 10, 1}),
		module([]byte{0, 2, 9, 'a'}),
		module(custom(SectionName, []byte{0, 0, 0, 9, 1, 2})),
		module(custom(SectionName, spec[:10])),
		// A custom section of length zero has no room for a name, so the
		// name must not be taken from the next section's bytes.
		module([]byte{0, 0}, custom(SectionName, spec)),
	}
}

// FuzzSection checks that, for any bytes, the walker and FromWasm never
// panic, never write to the caller's slice, refuse with exactly one of the
// package's sentinels, and only ever return bytes from inside the module.
func FuzzSection(f *testing.F) {
	for _, s := range wasmSeeds(f) {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, wasm []byte) {
		orig := bytes.Clone(wasm)

		section, err := Section(wasm)
		if !bytes.Equal(wasm, orig) {
			t.Fatal("Section wrote to its input")
		}
		if err != nil {
			checkRefusal(t, "Section", err)
			if section != nil {
				t.Fatalf("Section returned %d bytes with error %v", len(section), err)
			}
		} else if !within(wasm, section) {
			t.Fatalf("Section returned %d bytes that are not a sub-slice of the %d-byte module", len(section), len(wasm))
		}

		s, ferr := FromWasm(wasm)
		if !bytes.Equal(wasm, orig) {
			t.Fatal("FromWasm wrote to its input")
		}
		// FromWasm is Section then Parse, so it must agree with doing them
		// in turn: the same refusal, or the same functions.
		want, perr := Spec{}, err
		if err == nil {
			want, perr = Parse(section)
		}
		if (ferr == nil) != (perr == nil) {
			t.Fatalf("FromWasm err = %v, Section then Parse err = %v", ferr, perr)
		}
		if ferr != nil {
			checkRefusal(t, "FromWasm", ferr)
			if errors.Is(ferr, ErrNoSpec) != errors.Is(perr, ErrNoSpec) {
				t.Fatalf("FromWasm err = %v, Section then Parse err = %v", ferr, perr)
			}
			return
		}
		sameSpec(t, s, want)
	})
}

// FuzzParse checks that, for any section bytes, Parse never panics, never
// writes to its input, refuses only with ErrMalformed, is deterministic, and
// returns only unambiguous, well-formed function declarations.
func FuzzParse(f *testing.F) {
	f.Add(specBytes(f, fn("f", in("a", xdr.ScSpecTypeScSpecTypeU32))))
	f.Add(specBytes(f, fn("f"), fn("g"), fn("f", in("x", xdr.ScSpecTypeScSpecTypeU32)), fn("f")))
	f.Add([]byte{0, 0, 0, 9, 1, 2})
	f.Add([]byte{})
	if section, err := Section(loadOracle(f)); err == nil {
		f.Add(section)
	} else {
		f.Fatalf("the oracle fixture has no spec section: %v", err)
	}
	f.Fuzz(func(t *testing.T, section []byte) {
		orig := bytes.Clone(section)
		s, err := Parse(section)
		if !bytes.Equal(section, orig) {
			t.Fatal("Parse wrote to its input")
		}
		if err != nil {
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("Parse err = %v, want ErrMalformed", err)
			}
			return
		}
		again, err := Parse(section)
		if err != nil {
			t.Fatalf("second Parse of the same bytes failed: %v", err)
		}
		sameSpec(t, s, again)
		for name, fun := range s.functions {
			if fun.Name != name {
				t.Fatalf("function stored as %q is named %q", name, fun.Name)
			}
			if got, ok := s.Function(name); !ok || got.Name != name {
				t.Fatalf("Function(%q) = %+v, %v", name, got, ok)
			}
		}
	})
}

// checkRefusal requires err to carry exactly one of the package's sentinels,
// so a caller can always tell an absent spec from an unreadable one.
func checkRefusal(t *testing.T, what string, err error) {
	t.Helper()
	malformed, none := errors.Is(err, ErrMalformed), errors.Is(err, ErrNoSpec)
	if malformed == none {
		t.Fatalf("%s err = %v: ErrMalformed %v, ErrNoSpec %v; want exactly one", what, err, malformed, none)
	}
}

// within reports whether sub shares memory with, and lies inside, b.
func within(b, sub []byte) bool {
	if len(sub) == 0 {
		return true
	}
	for i := 0; i+len(sub) <= len(b); i++ {
		if &b[i] == &sub[0] {
			return true
		}
	}
	return false
}

// sameSpec requires two specs to declare the same functions, with the same
// argument names and types.
func sameSpec(t *testing.T, got, want Spec) {
	t.Helper()
	if got.Len() != want.Len() {
		t.Fatalf("%d functions, want %d", got.Len(), want.Len())
	}
	for name, w := range want.functions {
		g, ok := got.Function(name)
		if !ok || len(g.Inputs) != len(w.Inputs) {
			t.Fatalf("function %q: got %+v, want %+v", name, g, w)
		}
		for i := range w.Inputs {
			gb, gerr := g.Inputs[i].Type.MarshalBinary()
			wb, werr := w.Inputs[i].Type.MarshalBinary()
			if gerr != nil || werr != nil || g.Inputs[i].Name != w.Inputs[i].Name || !bytes.Equal(gb, wb) {
				t.Fatalf("function %q input %d: got %+v, want %+v", name, i, g.Inputs[i], w.Inputs[i])
			}
		}
	}
}
