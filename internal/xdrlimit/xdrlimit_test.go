package xdrlimit

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/stellar/go-stellar-sdk/xdr"
)

func nestedVec(levels int) xdr.ScVal {
	u := xdr.Uint32(0)
	v := xdr.ScVal{Type: xdr.ScValTypeScvU32, U32: &u}
	for i := 0; i < levels; i++ {
		vec := xdr.ScVec{v}
		p := &vec
		v = xdr.ScVal{Type: xdr.ScValTypeScvVec, Vec: &p}
	}
	return v
}

func encode(t testing.TB, v xdr.ScVal) string {
	t.Helper()
	b64, err := xdr.MarshalBase64(v)
	if err != nil {
		t.Fatal(err)
	}
	return b64
}

// TestDecodeDepth: nesting past MaxDepth is refused as ErrLimit, the same
// bytes decode under the SDK's default, and the level below decodes here.
func TestDecodeDepth(t *testing.T) {
	deepest := -1
	for levels := 0; levels <= MaxDepth; levels++ {
		var v xdr.ScVal
		if err := Decode("value", encode(t, nestedVec(levels)), &v); err != nil {
			if !errors.Is(err, ErrLimit) {
				t.Fatalf("%d levels: err = %v, want ErrLimit", levels, err)
			}
			want := "decode value: nesting exceeds the 64-level limit"
			if !strings.HasPrefix(err.Error(), want) {
				t.Fatalf("%d levels: err = %q, want prefix %q", levels, err, want)
			}
			break
		}
		deepest = levels
	}
	if deepest < 0 || deepest >= MaxDepth {
		t.Fatalf("deepest decodable nesting = %d; the %d-level limit never bit", deepest, MaxDepth)
	}
	var v xdr.ScVal
	if err := xdr.SafeUnmarshalBase64(encode(t, nestedVec(deepest+1)), &v); err != nil {
		t.Fatalf("SDK default refused %d levels too, so the limit is not what refused it: %v", deepest+1, err)
	}
}

// TestDecodeLengthComesFirst: an over-long input is refused by length before
// base64 is read. The input is not base64, so any other order would report a
// base64 error instead.
func TestDecodeLengthComesFirst(t *testing.T) {
	var v xdr.ScVal
	if err := Decode("value", strings.Repeat("!", MaxEncodedLen()+1), &v); !errors.Is(err, ErrLimit) {
		t.Fatalf("over limit: err = %v, want ErrLimit", err)
	}
	err := Decode("value", strings.Repeat("!", MaxEncodedLen()), &v)
	if err == nil || errors.Is(err, ErrLimit) {
		t.Fatalf("at limit: err = %v, want a base64 error, not the length limit", err)
	}
	if MaxEncodedLen() != base64.StdEncoding.EncodedLen(1<<20) {
		t.Fatalf("MaxEncodedLen = %d", MaxEncodedLen())
	}
}

func TestDecodeEmptyAndMalformed(t *testing.T) {
	var v xdr.ScVal
	for name, in := range map[string]string{"empty": "", "malformed": "AAAA"} {
		t.Run(name, func(t *testing.T) {
			err := Decode("value", in, &v)
			if err == nil || errors.Is(err, ErrLimit) || !strings.HasPrefix(err.Error(), "decode value: ") {
				t.Fatalf("err = %v, want a non-limit decode error", err)
			}
		})
	}
}
