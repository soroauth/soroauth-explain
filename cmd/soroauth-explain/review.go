package main

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	explain "github.com/soroauth/soroauth-explain"
	"github.com/soroauth/soroauth-explain/render"
	"github.com/stellar/go-stellar-sdk/xdr"
)

type reviewFlags struct {
	preimage string
	payload  string
	network  string
	assets   assetList
	json     bool
	strict   bool
}

// newReviewFlagSet registers the review flags. The completions spec is
// checked against exactly this set.
func newReviewFlagSet(stderr io.Writer) (*flag.FlagSet, *reviewFlags) {
	f := &reviewFlags{}
	fs := flag.NewFlagSet("soroauth-explain review", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usageText) }
	fs.StringVar(&f.preimage, "preimage", "", "the signing preimage as base64 XDR, or - to read soroauth payload output from stdin")
	fs.StringVar(&f.payload, "payload", "", "the 32-byte payload to be signed, as hex")
	fs.StringVar(&f.network, "network", "", "testnet, public, or a network passphrase")
	fs.Var(&f.assets, "asset", "a candidate asset as CODE:ISSUER; repeat for several")
	fs.BoolVar(&f.json, "json", false, "print the stable JSON rendering instead of text")
	fs.BoolVar(&f.strict, "strict", false, "exit 3 unless the review is decoded")
	return fs, f
}

// parsePayloadOutput reads what `soroauth payload` prints (soroauth-go
// v0.1.0 cmd/soroauth/payload.go:58-59):
//
//	preimage: <base64>
//	payload:  <hex>
//
// A single line with no label is taken as a bare base64 preimage, so the same
// stdin path serves a preimage piped from anywhere else. Any other line, a
// repeated label or a missing preimage is refused rather than skipped: the
// command's job is to show exactly what was handed to it.
func parsePayloadOutput(raw string) (preimage, payload string, err error) {
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	if len(lines) == 1 && !strings.Contains(lines[0], ":") {
		return strings.TrimSpace(lines[0]), "", nil
	}
	for _, l := range lines {
		label, value, ok := strings.Cut(strings.TrimSpace(l), ":")
		value = strings.TrimSpace(value)
		switch {
		case !ok:
			return "", "", fmt.Errorf("stdin line %q is not \"preimage: …\" or \"payload: …\"", l)
		case label == "preimage" && preimage == "":
			preimage = value
		case label == "payload" && payload == "":
			payload = value
		default:
			return "", "", fmt.Errorf("stdin line %q is unexpected or repeated", l)
		}
	}
	if preimage == "" {
		return "", "", errors.New("stdin has no \"preimage:\" line")
	}
	return preimage, payload, nil
}

// decodePreimage decodes an untrusted base64 preimage within the same limits
// as decodeEntry, checked in the same order: length first, then nesting.
func decodePreimage(encoded string) (xdr.HashIdPreimage, error) {
	if encoded == "" {
		return xdr.HashIdPreimage{}, errors.New("decode preimage: input is empty")
	}
	if len(encoded) > base64.StdEncoding.EncodedLen(maxDecodeBytes) {
		return xdr.HashIdPreimage{}, fmt.Errorf("decode preimage: %d base64 bytes exceeds the %d-byte decoded limit: %w",
			len(encoded), maxDecodeBytes, errDecodeLimit)
	}
	var pre xdr.HashIdPreimage
	err := xdr.SafeUnmarshalBase64WithOptions(encoded, &pre, xdr.DecodeOptions{MaxDepth: maxDecodeDepth})
	if errors.Is(err, xdr.ErrMaxDecodingDepthReached) {
		return xdr.HashIdPreimage{}, fmt.Errorf("decode preimage: nesting exceeds the %d-level limit: %w", maxDecodeDepth, errDecodeLimit)
	}
	if err != nil {
		return xdr.HashIdPreimage{}, fmt.Errorf("decode preimage: %w", err)
	}
	return pre, nil
}

func decodePayload(s string) ([32]byte, error) {
	var out [32]byte
	raw, err := hex.DecodeString(s)
	if err != nil {
		return out, fmt.Errorf("decode payload: %w", err)
	}
	if len(raw) != len(out) {
		return out, fmt.Errorf("decode payload: %d bytes, want %d", len(raw), len(out))
	}
	copy(out[:], raw)
	return out, nil
}

// runReview explains a signing preimage after checking it against the
// payload that will be signed. It is offline: unlike the default command it
// has no --rpc, because it runs at the moment of signing and nothing about
// that moment should depend on, or be sent to, a server.
func runReview(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs, f := newReviewFlagSet(stderr)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "soroauth-explain review: unexpected argument %q\n", fs.Arg(0))
		fs.Usage()
		return exitUsage
	}
	if f.preimage == "" {
		fmt.Fprintln(stderr, "soroauth-explain review: --preimage is required")
		fs.Usage()
		return exitUsage
	}

	encoded, payloadHex := strings.TrimSpace(f.preimage), ""
	if encoded == "-" {
		// The preimage line plus the payload line and their labels.
		limit := int64(base64.StdEncoding.EncodedLen(maxDecodeBytes) + stdinSlack)
		raw, err := io.ReadAll(io.LimitReader(stdin, limit+1))
		if err != nil {
			fmt.Fprintf(stderr, "soroauth-explain review: read stdin: %v\n", err)
			return exitError
		}
		if int64(len(raw)) > limit {
			fmt.Fprintf(stderr, "soroauth-explain review: stdin exceeds %d bytes: %v\n", limit, errDecodeLimit)
			return exitError
		}
		encoded, payloadHex, err = parsePayloadOutput(string(raw))
		if err != nil {
			fmt.Fprintf(stderr, "soroauth-explain review: %v\n", err)
			return exitError
		}
	}
	switch {
	case f.payload != "" && payloadHex != "" && !strings.EqualFold(f.payload, payloadHex):
		fmt.Fprintf(stderr, "soroauth-explain review: --payload %s differs from the payload on stdin %s\n", f.payload, payloadHex)
		return exitError
	case f.payload != "":
		payloadHex = f.payload
	case payloadHex == "":
		// Without the payload there is nothing to check the preimage
		// against, and "matches" would be a claim about nothing.
		fmt.Fprintln(stderr, "soroauth-explain review: --payload is required unless stdin carries soroauth payload output")
		fs.Usage()
		return exitUsage
	}

	pre, err := decodePreimage(encoded)
	if err != nil {
		fmt.Fprintf(stderr, "soroauth-explain review: %v\n", err)
		return exitError
	}
	payload, err := decodePayload(payloadHex)
	if err != nil {
		fmt.Fprintf(stderr, "soroauth-explain review: %v\n", err)
		return exitError
	}

	var opts []explain.Option
	if pp := networkPassphrase(f.network); pp != "" {
		opts = append(opts, explain.WithNetwork(pp))
	}
	if len(f.assets.assets) > 0 {
		opts = append(opts, explain.WithAssets(f.assets.assets...))
	}
	rev, err := explain.ExplainPreimage(pre, payload, opts...)
	if err != nil {
		fmt.Fprintf(stderr, "soroauth-explain review: %v\n", err)
		return exitError
	}

	if f.json {
		out, err := render.ReviewJSON(rev)
		if err != nil {
			fmt.Fprintf(stderr, "soroauth-explain review: %v\n", err)
			return exitError
		}
		stdout.Write(out)
	} else {
		io.WriteString(stdout, render.ReviewText(rev))
	}

	if f.strict && rev.Confidence != explain.ConfidenceDecoded {
		fmt.Fprintf(stderr, "soroauth-explain review: --strict: review is %s, not decoded\n", rev.Confidence)
		return exitNotDecoded
	}
	return exitOK
}
