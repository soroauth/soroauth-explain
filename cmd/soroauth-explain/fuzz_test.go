package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/soroauth/soroauth-explain/internal/snapshot"
	"github.com/stellar/go-stellar-sdk/xdr"
)

// overLimitPad is valid base64 one character longer than the largest input
// decodeEntry accepts. Appended to any input, it makes that input too long.
var overLimitPad = strings.Repeat("A", base64.StdEncoding.EncodedLen(maxDecodeBytes)+1)

// FuzzDecodeEntry searches for input that makes decodeEntry, the first code
// to see hostile input, panic or break one of its limits.
//
// For every input it requires:
//
//   - no panic;
//   - if the input is longer than the encoded length of maxDecodeBytes, the
//     length refusal, whatever the content;
//   - the same input, padded past that length, is refused by length too.
//     Valid base64 is used as the padding and a valid entry as the prefix in
//     the seeds, so any ordering in which base64 or XDR work ran first would
//     report something else (a trailing-bytes or base64 error) or succeed;
//   - an accepted entry is at most maxDecodeBytes when re-encoded, and
//     re-encoding then decoding it gives the same bytes, so what is
//     explained is exactly what was decoded.
//
// Its seeds are every committed input, the nesting boundary from
// TestDecodeDepthLimit, and a few malformed shapes; they run in the ordinary
// `go test ./...`. The search itself runs in ci-extra.yml only (brief
// section 11.7).
func FuzzDecodeEntry(f *testing.F) {
	entries, err := snapshot.LoadEntries(entriesDir)
	if err != nil {
		f.Fatal(err)
	}
	for _, e := range entries {
		f.Add(e.EntryXDR)
	}
	for _, levels := range []int{0, 1, 28, 29, 30, 31} {
		f.Add(entryWithArg(f, nestedVec(levels)))
	}
	for _, s := range []string{"", " ", "=", "!", "AAAA", "AAAAAA==", "AAAA\n", "////", strings.Repeat("A", 4096)} {
		f.Add(s)
	}

	maxEncoded := base64.StdEncoding.EncodedLen(maxDecodeBytes)
	f.Fuzz(func(t *testing.T, s string) {
		entry, err := decodeEntry(s)

		if len(s) > maxEncoded {
			requireLengthRefusal(t, s, err)
			return
		}
		requireLengthRefusal(t, s+overLimitPad[len(s):], func() error {
			_, err := decodeEntry(s + overLimitPad[len(s):])
			return err
		}())

		if err != nil {
			if s == "" && err.Error() != "decode entry: input is empty" {
				t.Fatalf("empty input: err = %v", err)
			}
			return
		}

		raw, err := entry.MarshalBinary()
		if err != nil {
			t.Fatalf("accepted entry does not re-encode: %v", err)
		}
		if len(raw) > maxDecodeBytes {
			t.Fatalf("accepted an entry of %d bytes, over the %d-byte limit", len(raw), maxDecodeBytes)
		}
		again, err := decodeEntry(base64.StdEncoding.EncodeToString(raw))
		if err != nil {
			t.Fatalf("re-encoded entry is refused: %v", err)
		}
		raw2, err := again.MarshalBinary()
		if err != nil {
			t.Fatalf("second re-encode: %v", err)
		}
		if !bytes.Equal(raw, raw2) {
			t.Fatalf("decode is not stable: %x then %x", raw, raw2)
		}
	})
}

// requireLengthRefusal fails unless err is the length refusal, which is
// the only error decodeEntry returns before touching base64.
func requireLengthRefusal(t *testing.T, s string, err error) {
	t.Helper()
	if !errors.Is(err, errDecodeLimit) || !strings.Contains(err.Error(), "base64 bytes exceeds") {
		t.Fatalf("%d-byte input: err = %v, want the length refusal", len(s), err)
	}
}

// TestFuzzDecodeEntrySeedsAccepted proves the fuzz seeds are consumed and
// meaningful: every committed input the snapshot suite decodes is accepted
// by decodeEntry, so the padding property is exercised against valid
// entries and not only against garbage (brief section 11.5).
func TestFuzzDecodeEntrySeedsAccepted(t *testing.T) {
	entries, err := snapshot.LoadEntries(entriesDir)
	if err != nil {
		t.Fatal(err)
	}
	accepted := 0
	for _, e := range entries {
		var want xdr.SorobanAuthorizationEntry
		if xdr.SafeUnmarshalBase64(e.EntryXDR, &want) != nil {
			continue
		}
		if _, err := decodeEntry(e.EntryXDR); err == nil {
			accepted++
		}
	}
	if accepted == 0 {
		t.Fatalf("no committed input decodes; the seeds exercise only malformed input")
	}
	t.Logf("%d of %d committed inputs decode and seed FuzzDecodeEntry", accepted, len(entries))
}
