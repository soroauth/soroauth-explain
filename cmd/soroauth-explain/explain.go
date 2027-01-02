package main

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	explain "github.com/soroauth/soroauth-explain"
	"github.com/soroauth/soroauth-explain/render"
	"github.com/soroauth/soroauth-explain/spec"
	soroauth "github.com/soroauth/soroauth-go"
	"github.com/stellar/go-stellar-sdk/network"
	"github.com/stellar/go-stellar-sdk/xdr"
)

// The decode limits are this tool's own guarantee about hostile input, not
// borrowed ones: an entry arrives from whoever sent it, and the bound must not
// move because a dependency's constant did.
//
// They match soroauth-go's (main, decode.go:35 MaxDecodeDepth = 64 and
// decode.go:39 MaxDecodeInputBytes = 1 << 20, read at 0a45f4c on 2026-09-28).
// If soroauth-go is ever re-pinned to a release with DecodeAuthorizationEntry,
// add a test asserting the two agree; do not swap one for the other.
const (
	// maxDecodeDepth bounds XDR nesting during decoding. The SDK's default
	// is 1500 (go-xdr xdr3/decode.go:36), far past anything a valid entry
	// needs, and Explain refuses below this anyway (DefaultMaxDepth 32).
	maxDecodeDepth = 64

	// maxDecodeBytes bounds the decoded size of an entry: 1 MiB.
	maxDecodeBytes = 1 << 20

	// stdinSlack is how much surrounding whitespace --entry - and
	// --entry @path tolerate on top of the longest valid base64 input.
	stdinSlack = 4096
)

// rpcTimeout bounds all of --rpc's requests for one input together.
const rpcTimeout = 30 * time.Second

// errPlainHTTP is the refusal of an http:// --rpc URL that is not loopback.
var errPlainHTTP = errors.New("plain http is accepted only to a loopback address (127.0.0.0/8 or [::1]); use https")

// checkRPCURL accepts an https URL, or an http URL whose host is a loopback
// IP literal.
//
// Over plain HTTP anyone on the path can answer with any spec. spec.RPC.Wasm
// checks that the code it is served hashes to the code hash in the instance,
// but both come from the same response, so that check proves consistency, not
// origin. A spec only names arguments and never makes a call decoded, but a
// name is still something a reader acts on, so its source should be the RPC
// the user named. Loopback stays allowed for a local node and for tests.
//
// "localhost" is refused over http: it is a name, resolved at request time,
// and this check would be trusting the resolver to keep it on the machine.
// The literal addresses say exactly what they mean.
func checkRPCURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return errors.New("is not an http or https URL")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if ip := net.ParseIP(u.Hostname()); ip != nil && ip.IsLoopback() {
			return nil
		}
		return errPlainHTTP
	}
	return errors.New("is not an http or https URL")
}

// rpcClient is the HTTP client --rpc uses. It applies checkRPCURL to every
// redirect too, so an https URL cannot be redirected to plain http.
func rpcClient() *http.Client {
	return &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			if err := checkRPCURL(req.URL.String()); err != nil {
				return fmt.Errorf("refused redirect to %s: %w", req.URL.Redacted(), err)
			}
			return nil
		},
	}
}

// errDecodeLimit marks an input refused by a decode limit, as distinct from
// input that is malformed.
var errDecodeLimit = errors.New("input exceeds a decode limit")

// decodeEntry decodes an untrusted base64 authorization entry within this
// tool's limits.
func decodeEntry(encoded string) (xdr.SorobanAuthorizationEntry, error) {
	var entry xdr.SorobanAuthorizationEntry
	if err := decodeLimited("entry", encoded, &entry); err != nil {
		return xdr.SorobanAuthorizationEntry{}, err
	}
	return entry, nil
}

// decodeEnvelope decodes an untrusted base64 transaction envelope within the
// same limits as an entry. An envelope's entries are nested inside it, so a
// limit that bounds an entry alone bounds them all together here.
func decodeEnvelope(encoded string) (xdr.TransactionEnvelope, error) {
	var env xdr.TransactionEnvelope
	if err := decodeLimited("envelope", encoded, &env); err != nil {
		return xdr.TransactionEnvelope{}, err
	}
	return env, nil
}

// decodeLimited decodes untrusted base64 XDR into v within this tool's
// limits.
//
// The length is checked first, before any base64 or XDR work, because
// SafeUnmarshalBase64WithOptions overwrites MaxInputLen with the decoded
// length of whatever it is handed and so can never refuse long input itself
// (go-stellar-sdk v0.9.0 xdr/main.go:68-69; the same ordering argument is
// made in soroauth-go main decode.go:66-68).
func decodeLimited(what, encoded string, v any) error {
	if encoded == "" {
		return fmt.Errorf("decode %s: input is empty", what)
	}
	if len(encoded) > base64.StdEncoding.EncodedLen(maxDecodeBytes) {
		return fmt.Errorf("decode %s: %d base64 bytes exceeds the %d-byte decoded limit: %w",
			what, len(encoded), maxDecodeBytes, errDecodeLimit)
	}
	err := xdr.SafeUnmarshalBase64WithOptions(encoded, v, xdr.DecodeOptions{MaxDepth: maxDecodeDepth})
	if errors.Is(err, xdr.ErrMaxDecodingDepthReached) {
		return fmt.Errorf("decode %s: nesting exceeds the %d-level limit: %w", what, maxDecodeDepth, errDecodeLimit)
	}
	if err != nil {
		return fmt.Errorf("decode %s: %w", what, err)
	}
	return nil
}

// networkPassphrase resolves --network. The names are the SDK's constants
// (go-stellar-sdk v0.9.0 network/main.go:16,18); anything else is taken as a
// passphrase verbatim. Empty means no network, and so no asset labels.
func networkPassphrase(name string) string {
	switch name {
	case "testnet":
		return network.TestNetworkPassphrase
	case "public":
		return network.PublicNetworkPassphrase
	}
	return name
}

// networkNote returns a diagnostic for a --network value that is neither one
// of the names networkPassphrase knows nor shaped like a passphrase, and ""
// otherwise.
//
// Such a value is still used verbatim, as before: refusing it would turn away
// a private network's passphrase, and the guess "you meant testnet" is
// exactly the kind this tool does not make. But a mistyped name ("tesnet",
// "Testnet", "mainnet") derives no Stellar Asset Contract ID, so every token
// renders "not identified on this network" with nothing to say the network
// was never recognised. The note says so on stderr; stdout and the exit
// status do not change.
//
// "Shaped like a passphrase" means it contains " ; ", which every passphrase
// the SDK defines does (go-stellar-sdk v0.9.0 network/main.go:16,18,20). The
// check only decides whether to print a note, never what is labelled.
func networkNote(name string) string {
	if name == "" || name == "testnet" || name == "public" || strings.Contains(name, " ; ") {
		return ""
	}
	note := fmt.Sprintf("--network %q is not testnet or public, so it is used verbatim as a network passphrase;"+
		" a contract is labelled with an asset only if its ID derives from that exact passphrase", name)
	for _, known := range []string{"testnet", "public"} {
		if strings.EqualFold(strings.TrimSpace(name), known) {
			note += fmt.Sprintf(" (names are case-sensitive: did you mean %s?)", known)
		}
	}
	return note
}

type explainFlags struct {
	entry    string
	envelope string
	network  string
	rpc      string
	assets   assetList
	json     bool
	strict   bool
}

// assetList is the repeatable --asset flag. Each value must parse as
// CODE:ISSUER; anything else is rejected when the flag is parsed, so a
// mistyped candidate is a usage error rather than one silently dropped.
type assetList struct {
	labels []string
	assets []xdr.Asset
}

func (l *assetList) String() string { return strings.Join(l.labels, ",") }

func (l *assetList) Set(v string) error {
	code, issuer, ok := strings.Cut(v, ":")
	if !ok {
		if v == "native" {
			return errors.New("native is always a candidate and needs no --asset")
		}
		return fmt.Errorf("%q is not CODE:ISSUER", v)
	}
	a, err := xdr.NewCreditAsset(code, issuer)
	if err != nil {
		return fmt.Errorf("%q is not CODE:ISSUER: %v", v, err)
	}
	l.labels = append(l.labels, v)
	l.assets = append(l.assets, a)
	return nil
}

// newExplainFlagSet registers the explain flags. The completions spec is
// checked against exactly this set.
func newExplainFlagSet(stderr io.Writer) (*flag.FlagSet, *explainFlags) {
	f := &explainFlags{}
	fs := flag.NewFlagSet("soroauth-explain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage()) }
	fs.StringVar(&f.entry, "entry", "", "the entry as base64 XDR, - to read it from stdin, or @path to read it from a file")
	fs.StringVar(&f.envelope, "envelope", "", "a transaction envelope as base64 XDR, - to read it from stdin, or @path to read it from a file")
	fs.StringVar(&f.network, "network", "", "testnet, public, or a network passphrase")
	fs.Var(&f.assets, "asset", "a candidate asset as CODE:ISSUER; repeat for several")
	fs.StringVar(&f.rpc, "rpc", "", "a Soroban RPC URL to fetch contract specs from (makes network requests)")
	fs.BoolVar(&f.json, "json", false, "print the stable JSON rendering instead of text")
	fs.BoolVar(&f.strict, "strict", false, "exit 3 unless the explanation is decoded")
	return fs, f
}

// readInput returns the base64 input an --entry or --envelope value names:
// the value itself, stdin for "-", or the contents of path for "@path".
//
// "@" cannot begin base64 input, whose alphabet is A-Z, a-z, 0-9, "+", "/"
// and "=" (RFC 4648 section 4), so an @ value is never mistaken for an
// entry. Stdin and a file are read through the same bound, so a file is no
// way around the decode limit: at most the longest valid base64 input plus
// stdinSlack bytes are read, and anything longer is refused with
// errDecodeLimit before any base64 or XDR work. Tools that print XDR end it
// with a newline, and the XDR decoder rejects one, so surrounding whitespace
// is trimmed on every path.
func readInput(value string, stdin io.Reader) (string, error) {
	var (
		src  io.Reader
		what string
	)
	switch {
	case value == "-":
		src, what = stdin, "stdin"
	case strings.HasPrefix(value, "@"):
		path := value[1:]
		file, err := os.Open(path)
		if err != nil {
			return "", fmt.Errorf("read file: %w", err)
		}
		defer file.Close()
		src, what = file, fmt.Sprintf("file %q", path)
	default:
		return strings.TrimSpace(value), nil
	}
	limit := int64(base64.StdEncoding.EncodedLen(maxDecodeBytes) + stdinSlack)
	raw, err := io.ReadAll(io.LimitReader(src, limit+1))
	if err != nil {
		return "", fmt.Errorf("read %s: %w", what, err)
	}
	if int64(len(raw)) > limit {
		return "", fmt.Errorf("%s exceeds %d bytes: %w", what, limit, errDecodeLimit)
	}
	return strings.TrimSpace(string(raw)), nil
}

func runExplain(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs, f := newExplainFlagSet(stderr)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "soroauth-explain: unexpected argument %q\n", fs.Arg(0))
		fs.Usage()
		return exitUsage
	}
	if f.rpc != "" {
		if err := checkRPCURL(f.rpc); err != nil {
			fmt.Fprintf(stderr, "soroauth-explain: --rpc %q: %v\n", f.rpc, err)
			fs.Usage()
			return exitUsage
		}
	}
	if (f.entry == "") == (f.envelope == "") {
		fmt.Fprintln(stderr, "soroauth-explain: exactly one of --entry and --envelope is required")
		fs.Usage()
		return exitUsage
	}

	flagName, value := "--entry", f.entry
	if f.envelope != "" {
		flagName, value = "--envelope", f.envelope
	}
	encoded, err := readInput(value, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "soroauth-explain: %s: %v\n", flagName, err)
		return exitError
	}

	var opts []explain.Option
	if pp := networkPassphrase(f.network); pp != "" {
		opts = append(opts, explain.WithNetwork(pp))
	}
	if len(f.assets.assets) > 0 {
		opts = append(opts, explain.WithAssets(f.assets.assets...))
	}

	var (
		text       string
		jsonOut    func() ([]byte, error)
		confidence explain.Confidence
	)
	if f.envelope != "" {
		env, err := decodeEnvelope(encoded)
		if err != nil {
			fmt.Fprintf(stderr, "soroauth-explain: %v\n", err)
			return exitError
		}
		if note := networkNote(f.network); note != "" {
			fmt.Fprintf(stderr, "soroauth-explain: %s\n", note)
		}
		if f.rpc != "" {
			opts = append(opts, fetchSpecs(f.rpc, envelopeContracts(env), stderr))
		}
		exp, err := explain.ExplainEnvelope(env, opts...)
		if err != nil {
			fmt.Fprintf(stderr, "soroauth-explain: %v\n", err)
			return exitError
		}
		text, confidence = render.EnvelopeText(exp), exp.Confidence
		jsonOut = func() ([]byte, error) { return render.EnvelopeJSON(exp) }
	} else {
		entry, err := decodeEntry(encoded)
		if err != nil {
			fmt.Fprintf(stderr, "soroauth-explain: %v\n", err)
			return exitError
		}
		if note := networkNote(f.network); note != "" {
			fmt.Fprintf(stderr, "soroauth-explain: %s\n", note)
		}
		if f.rpc != "" {
			opts = append(opts, fetchSpecs(f.rpc, spec.Contracts(entry), stderr))
		}
		exp, err := explain.Explain(entry, opts...)
		if err != nil {
			fmt.Fprintf(stderr, "soroauth-explain: %v\n", err)
			return exitError
		}
		text, confidence = render.Text(exp), exp.Confidence
		jsonOut = func() ([]byte, error) { return render.JSON(exp) }
	}

	if f.json {
		out, err := jsonOut()
		if err != nil {
			fmt.Fprintf(stderr, "soroauth-explain: %v\n", err)
			return exitError
		}
		stdout.Write(out)
	} else {
		io.WriteString(stdout, text)
	}

	if f.strict && confidence != explain.ConfidenceDecoded {
		fmt.Fprintf(stderr, "soroauth-explain: --strict: explanation is %s, not decoded\n", confidence)
		return exitNotDecoded
	}
	return exitOK
}

// fetchSpecs is the only network access in this tool, and runs only when
// --rpc is given. A fetch that fails leaves that contract unnamed; it never
// fails the command, and it never changes what is decoded.
func fetchSpecs(rpcURL string, contracts []string, stderr io.Writer) explain.Option {
	ctx, cancel := context.WithTimeout(context.Background(), rpcTimeout)
	defer cancel()
	r := spec.RPC{URL: rpcURL, Client: rpcClient()}
	specs := map[string]spec.Spec{}
	for _, c := range contracts {
		s, err := r.Spec(ctx, c)
		if err != nil {
			switch {
			case errors.Is(err, spec.ErrNotWasm):
				// A built-in contract such as a Stellar Asset Contract has no
				// wasm and so no spec; that is expected, not a failure.
			case errors.Is(err, spec.ErrNoSpec):
				// The code was fetched and hash-checked, and it declares no
				// interface. Retrying, or another RPC, would not change that,
				// so it is worded apart from a failed fetch.
				fmt.Fprintf(stderr, "soroauth-explain: --rpc: %s publishes no contract spec; its arguments stay unnamed\n", c)
			case errors.Is(err, spec.ErrMalformed):
				// The code was fetched and hash-checked, but it or its spec
				// does not parse. That is neither a failed fetch nor an absent
				// spec, so it is worded apart from both, and the decode error
				// is kept so the reader can see what did not parse.
				fmt.Fprintf(stderr, "soroauth-explain: --rpc: %s publishes code or a contract spec this tool cannot read; its arguments stay unnamed: %v\n", c, err)
			default:
				fmt.Fprintf(stderr, "soroauth-explain: --rpc: no spec for %s: %v\n", c, err)
			}
			continue
		}
		specs[c] = s
	}
	return explain.WithSpecs(specs)
}

// maxEnvelopeContracts bounds how many contracts --rpc looks up for one
// envelope, so a transaction naming many contracts cannot turn into
// unbounded requests. spec.Contracts bounds each entry the same way.
const maxEnvelopeContracts = 64

// envelopeContracts lists the distinct contracts an envelope invokes
// directly and through its entries, in order, up to maxEnvelopeContracts.
func envelopeContracts(env xdr.TransactionEnvelope) []string {
	var ops []xdr.Operation
	switch env.Type {
	case xdr.EnvelopeTypeEnvelopeTypeTxV0:
		if env.V0 != nil {
			ops = env.V0.Tx.Operations
		}
	case xdr.EnvelopeTypeEnvelopeTypeTx:
		if env.V1 != nil {
			ops = env.V1.Tx.Operations
		}
	case xdr.EnvelopeTypeEnvelopeTypeTxFeeBump:
		if env.FeeBump != nil && env.FeeBump.Tx.InnerTx.V1 != nil {
			ops = env.FeeBump.Tx.InnerTx.V1.Tx.Operations
		}
	}
	var out []string
	seen := map[string]bool{}
	add := func(c string) {
		if !seen[c] && len(out) < maxEnvelopeContracts {
			seen[c] = true
			out = append(out, c)
		}
	}
	for _, op := range ops {
		ihf, ok := op.Body.GetInvokeHostFunctionOp()
		if !ok {
			continue
		}
		if args, ok := ihf.HostFunction.GetInvokeContract(); ok {
			if c, err := soroauth.FormatAddress(args.ContractAddress); err == nil {
				add(c)
			}
		}
		for _, entry := range ihf.Auth {
			for _, c := range spec.Contracts(entry) {
				add(c)
			}
		}
	}
	return out
}
