package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	explain "github.com/soroauth/soroauth-explain"
	"github.com/soroauth/soroauth-explain/internal/snapshot"
	"github.com/soroauth/soroauth-explain/spec"
	soroauth "github.com/soroauth/soroauth-go"
	"github.com/stellar/go-stellar-sdk/network"
	"github.com/stellar/go-stellar-sdk/xdr"
)

const (
	entriesDir   = "../../testdata/entries"
	snapshotsDir = "../../testdata/snapshots"
)

func runCLI(t testing.TB, stdin string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(args, strings.NewReader(stdin), &out, &errOut)
	return out.String(), errOut.String(), code
}

func loadEntry(t testing.TB, name string) snapshot.Entry {
	t.Helper()
	entries, err := snapshot.LoadEntries(entriesDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name == name {
			return e
		}
	}
	t.Fatalf("no entry %s", name)
	return snapshot.Entry{}
}

// TestCLIMatchesSnapshots runs every committed input through the CLI, in
// both formats, and requires the committed snapshot on stdout. A refused
// entry must exit 1 with nothing on stdout.
func TestCLIMatchesSnapshots(t *testing.T) {
	entries, err := snapshot.LoadEntries(entriesDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatal("no entries")
	}
	for _, e := range entries {
		t.Run(e.Name, func(t *testing.T) {
			txt, err := snapshot.Read(snapshotsDir, e.Name, "txt")
			if err != nil {
				t.Fatal(err)
			}
			js, err := snapshot.Read(snapshotsDir, e.Name, "json")
			if err != nil {
				t.Fatal(err)
			}
			base := []string{"--entry", e.EntryXDR, "--network", e.NetworkPassphrase}
			if e.EnvelopeXDR != "" {
				base = []string{"--envelope", e.EnvelopeXDR, "--network", e.NetworkPassphrase}
			}
			// An entry with recorded specs is explained through the real
			// --rpc path, against a local RPC serving exactly those specs.
			if len(e.Specs) > 0 {
				srv := httptest.NewServer(newFakeRPC(t, e.Specs))
				defer srv.Close()
				base = append(base, "--rpc", srv.URL)
			}
			for _, a := range e.Assets {
				base = append(base, "--asset", a)
			}
			refused := bytes.HasPrefix(txt, []byte("error: "))
			for _, tc := range []struct {
				args []string
				want []byte
			}{
				{base, txt},
				{append(append([]string{}, base...), "--json"), js},
			} {
				out, errOut, code := runCLI(t, "", tc.args...)
				if refused {
					if code != exitError || out != "" || !strings.Contains(errOut, strings.TrimPrefix(strings.TrimSpace(string(txt)), "error: ")) {
						t.Fatalf("refusal: code %d, stdout %q, stderr %q", code, out, errOut)
					}
					continue
				}
				if code != exitOK || out != string(tc.want) || errOut != "" {
					t.Fatalf("code %d, stderr %q\n--- stdout ---\n%s\n--- snapshot ---\n%s", code, errOut, out, tc.want)
				}
			}
		})
	}
}

func TestCLIStdin(t *testing.T) {
	e := loadEntry(t, "built_native_sac_transfer")
	want, err := snapshot.Read(snapshotsDir, e.Name, "txt")
	if err != nil {
		t.Fatal(err)
	}
	for name, stdin := range map[string]string{
		"trailing_newline": e.EntryXDR + "\n",
		"crlf":             e.EntryXDR + "\r\n",
		"surrounding":      "  \t" + e.EntryXDR + " \n\n",
		"bare":             e.EntryXDR,
	} {
		t.Run(name, func(t *testing.T) {
			out, errOut, code := runCLI(t, stdin, "--entry", "-", "--network", "testnet")
			if code != exitOK || out != string(want) {
				t.Fatalf("code %d, stderr %q, stdout:\n%s", code, errOut, out)
			}
		})
	}
	t.Run("flag_value_trimmed", func(t *testing.T) {
		out, _, code := runCLI(t, "", "--entry", e.EntryXDR+"\n", "--network", "testnet")
		if code != exitOK || out != string(want) {
			t.Fatalf("code %d", code)
		}
	})
	t.Run("empty", func(t *testing.T) {
		out, errOut, code := runCLI(t, "\n", "--entry", "-")
		if code != exitError || out != "" || !strings.Contains(errOut, "input is empty") {
			t.Fatalf("code %d, stdout %q, stderr %q", code, out, errOut)
		}
	})
	t.Run("over_limit", func(t *testing.T) {
		big := strings.Repeat("A", base64.StdEncoding.EncodedLen(maxDecodeBytes)+stdinSlack+1)
		out, errOut, code := runCLI(t, big, "--entry", "-")
		wantErr := fmt.Sprintf("stdin exceeds %d bytes: %v", base64.StdEncoding.EncodedLen(maxDecodeBytes)+stdinSlack, errDecodeLimit)
		if code != exitError || out != "" || !strings.Contains(errOut, wantErr) {
			t.Fatalf("code %d, stdout %q, stderr %q, want it to contain %q", code, out, errOut, wantErr)
		}
	})
}

// TestCLIInputFile: --entry @path and --envelope @path read the file with the
// same trimming and the same size bound as stdin, and a file that cannot be
// read is an error with nothing on stdout.
func TestCLIInputFile(t *testing.T) {
	e := loadEntry(t, "built_native_sac_transfer")
	dir := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, format := range []string{"txt", "json"} {
		want, err := snapshot.Read(snapshotsDir, e.Name, format)
		if err != nil {
			t.Fatal(err)
		}
		for name, content := range map[string]string{
			"trailing_newline": e.EntryXDR + "\n",
			"crlf":             e.EntryXDR + "\r\n",
			"surrounding":      "  \t" + e.EntryXDR + " \n\n",
			"bare":             e.EntryXDR,
		} {
			t.Run(format+"/"+name, func(t *testing.T) {
				path := write(format+"_"+name, content)
				args := []string{"--entry", "@" + path, "--network", "testnet"}
				if format == "json" {
					args = append(args, "--json")
				}
				out, errOut, code := runCLI(t, "", args...)
				if code != exitOK || out != string(want) || errOut != "" {
					t.Fatalf("code %d, stderr %q, stdout:\n%s", code, errOut, out)
				}
			})
		}
	}

	t.Run("envelope", func(t *testing.T) {
		env := loadEntry(t, "envelope_testnet_two_address_entries")
		want, err := snapshot.Read(snapshotsDir, env.Name, "txt")
		if err != nil {
			t.Fatal(err)
		}
		path := write("envelope", env.EnvelopeXDR+"\n")
		out, errOut, code := runCLI(t, "", "--envelope", "@"+path, "--network", "testnet")
		if code != exitOK || out != string(want) {
			t.Fatalf("code %d, stderr %q, stdout:\n%s", code, errOut, out)
		}
	})

	t.Run("stdin_not_read", func(t *testing.T) {
		// A file input must not fall back to stdin: stdin here holds a
		// different, valid entry.
		other := loadEntry(t, "built_impostor_transfer")
		want, err := snapshot.Read(snapshotsDir, e.Name, "txt")
		if err != nil {
			t.Fatal(err)
		}
		path := write("not_stdin", e.EntryXDR)
		out, _, code := runCLI(t, other.EntryXDR, "--entry", "@"+path, "--network", "testnet")
		if code != exitOK || out != string(want) {
			t.Fatalf("code %d, stdout:\n%s", code, out)
		}
	})

	for name, tc := range map[string]struct {
		arg     string
		wantErr string
	}{
		"missing":   {"@" + filepath.Join(dir, "does-not-exist"), "--entry: read file: open "},
		"no_path":   {"@", "--entry: read file: open : "},
		"directory": {"@" + dir, "--entry: read file "},
		"empty":     {"@" + write("empty", "\n"), "input is empty"},
		// The read bound, not only the decoder's length check after it,
		// refuses: "file ... exceeds N bytes" is only ever said by the read.
		"over_limit": {"@" + write("big", strings.Repeat("A", base64.StdEncoding.EncodedLen(maxDecodeBytes)+stdinSlack+1)),
			fmt.Sprintf("big\" exceeds %d bytes: %v", base64.StdEncoding.EncodedLen(maxDecodeBytes)+stdinSlack, errDecodeLimit)},
	} {
		t.Run(name, func(t *testing.T) {
			out, errOut, code := runCLI(t, "", "--entry", tc.arg)
			if code != exitError || out != "" || !strings.Contains(errOut, tc.wantErr) {
				t.Fatalf("code %d, stdout %q, stderr %q, want it to contain %q", code, out, errOut, tc.wantErr)
			}
		})
	}

	t.Run("at_limit", func(t *testing.T) {
		// The longest file the read bound accepts, the longest base64 the
		// decode limit accepts plus stdinSlack bytes of whitespace, is read in
		// full, trimmed, and reaches the decoder, which refuses it as XDR,
		// not as too long.
		path := write("at_limit", strings.Repeat("A", base64.StdEncoding.EncodedLen(maxDecodeBytes))+strings.Repeat("\n", stdinSlack))
		out, errOut, code := runCLI(t, "", "--entry", "@"+path)
		if code != exitError || out != "" || strings.Contains(errOut, "exceeds") {
			t.Fatalf("code %d, stdout %q, stderr %q", code, out, errOut)
		}
	})
}

// TestCLIAsset: --asset is repeatable, and a value that is not CODE:ISSUER
// is a usage error with nothing on stdout.
func TestCLIAsset(t *testing.T) {
	e := loadEntry(t, "built_usdc_transfer_with_asset")
	const usdc = "USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN"
	const other = "USDC:GAHKEAKBDDC467S3PFXPROVU6SBPQXDEWLUUTCPIIGD5MIO3KRRWS5HV"

	out, _, code := runCLI(t, "", "--entry", e.EntryXDR, "--network", "public", "--asset", other, "--asset", usdc, "--strict")
	if code != exitOK || !strings.Contains(out, "Transfer 100.0000000 "+usdc) {
		t.Fatalf("repeated --asset: code %d\n%s", code, out)
	}
	out, _, code = runCLI(t, "", "--entry", e.EntryXDR, "--network", "public", "--asset", other)
	if code != exitOK || !strings.Contains(out, "[partial]") || strings.Contains(out, "USDC:") {
		t.Fatalf("non-deriving --asset labelled the contract: code %d\n%s", code, out)
	}
	for name, v := range map[string]string{
		"native":        "native",
		"no_issuer":     "USDC",
		"bad_issuer":    "USDC:GNOTANACCOUNT",
		"code_too_long": "ABCDEFGHIJKLM:" + "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN",
		"empty":         "",
	} {
		t.Run(name, func(t *testing.T) {
			out, errOut, code := runCLI(t, "", "--entry", e.EntryXDR, "--network", "public", "--asset", v)
			if code != exitUsage || out != "" || !strings.Contains(errOut, "--asset") {
				t.Fatalf("code %d, stdout %q, stderr %q", code, out, errOut)
			}
		})
	}
}

// TestCLIRealPipe builds the binary and feeds it through a shell pipe, with
// the trailing newline a real producer prints.
func TestCLIRealPipe(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "soroauth-explain")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	e := loadEntry(t, "built_native_sac_transfer")
	want, err := snapshot.Read(snapshotsDir, e.Name, "json")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", `printf '%s\n' "$ENTRY" | "$BIN" --entry - --network testnet --json`)
	cmd.Env = append(os.Environ(), "ENTRY="+e.EntryXDR, "BIN="+bin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("pipe: %v\nstderr: %s", err, stderr.String())
	}
	if !bytes.Equal(stdout.Bytes(), want) {
		t.Fatalf("piped output differs from the snapshot:\n%s", stdout.String())
	}

	// A failing pipe still leaves stdout clean for `--json | jq`.
	cmd = exec.Command("sh", "-c", `printf 'not-base64\n' | "$BIN" --entry - --json`)
	cmd.Env = append(os.Environ(), "BIN="+bin)
	stdout.Reset()
	stderr.Reset()
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != exitError || stdout.Len() != 0 || stderr.Len() == 0 {
		t.Fatalf("failing pipe: err %v, stdout %q, stderr %q", err, stdout.String(), stderr.String())
	}
}

func TestCLIStrict(t *testing.T) {
	decoded := loadEntry(t, "built_native_sac_transfer")
	partial := loadEntry(t, "built_impostor_transfer")

	out, _, code := runCLI(t, "", "--entry", decoded.EntryXDR, "--network", "testnet", "--strict")
	if code != exitOK || !strings.Contains(out, "[decoded]") {
		t.Fatalf("decoded under --strict: code %d", code)
	}
	out, errOut, code := runCLI(t, "", "--entry", partial.EntryXDR, "--network", "testnet", "--strict")
	if code != exitNotDecoded || !strings.Contains(errOut, "partial, not decoded") {
		t.Fatalf("partial under --strict: code %d, stderr %q", code, errOut)
	}
	if !strings.Contains(out, "Not determined:") {
		t.Fatal("--strict failure must still print the rendering")
	}
	// Without --network nothing is labelled, so the SAC transfer is partial
	// and --strict fails: the flag a policy engine relies on cannot pass by
	// omission.
	if _, _, code := runCLI(t, "", "--entry", decoded.EntryXDR, "--strict"); code != exitNotDecoded {
		t.Fatalf("no network under --strict: code %d", code)
	}
}

func TestCLINetworkNames(t *testing.T) {
	for name, want := range map[string]string{
		"testnet":  network.TestNetworkPassphrase,
		"public":   network.PublicNetworkPassphrase,
		"":         "",
		"My Net 1": "My Net 1",
	} {
		if got := networkPassphrase(name); got != want {
			t.Errorf("networkPassphrase(%q) = %q, want %q", name, got, want)
		}
	}
	e := loadEntry(t, "built_native_sac_transfer")
	for flagValue, wantLabel := range map[string]bool{"testnet": true, network.TestNetworkPassphrase: true, "public": false} {
		out, _, _ := runCLI(t, "", "--entry", e.EntryXDR, "--network", flagValue)
		if got := strings.Contains(out, "asset    = native"); got != wantLabel {
			t.Errorf("--network %q: labelled %v, want %v", flagValue, got, wantLabel)
		}
	}
}

// TestCLINetworkNote checks that a --network value that is neither a known
// name nor shaped like a passphrase gets a note on stderr, and that the note
// changes nothing else: stdout carries only the rendering, the exit status is
// the same, and no value earns a label it would not have earned without it.
func TestCLINetworkNote(t *testing.T) {
	e := loadEntry(t, "built_native_sac_transfer")
	tests := []struct {
		name      string
		args      []string
		wantNote  bool
		wantHint  string // "" for no "did you mean"
		wantCode  int
		wantLabel bool
	}{
		{name: "testnet", args: []string{"--network", "testnet"}, wantLabel: true},
		{name: "testnet json", args: []string{"--network", "testnet", "--json"}, wantLabel: true},
		{name: "public", args: []string{"--network", "public"}},
		{name: "no network", args: nil},
		{name: "sdk test passphrase", args: []string{"--network", network.TestNetworkPassphrase}, wantLabel: true},
		{name: "sdk future passphrase", args: []string{"--network", network.FutureNetworkPassphrase}},
		{name: "private passphrase", args: []string{"--network", "Standalone Network ; February 2017"}},
		{name: "misspelled", args: []string{"--network", "tesnet"}, wantNote: true},
		{name: "unknown name", args: []string{"--network", "mainnet"}, wantNote: true},
		{name: "wrong case", args: []string{"--network", "Testnet"}, wantNote: true, wantHint: "did you mean testnet?"},
		{name: "wrong case public", args: []string{"--network", "PUBLIC"}, wantNote: true, wantHint: "did you mean public?"},
		{name: "padded", args: []string{"--network", " testnet "}, wantNote: true, wantHint: "did you mean testnet?"},
		{name: "misspelled strict", args: []string{"--network", "tesnet", "--strict"}, wantNote: true, wantCode: exitNotDecoded},
		{name: "misspelled json", args: []string{"--network", "tesnet", "--json"}, wantNote: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := append([]string{"--entry", e.EntryXDR}, tt.args...)
			stdout, stderr, code := runCLI(t, "", args...)
			if code != tt.wantCode {
				t.Fatalf("exit %d, want %d; stderr: %s", code, tt.wantCode, stderr)
			}
			if got := strings.Contains(stderr, "is not testnet or public"); got != tt.wantNote {
				t.Errorf("note on stderr = %v, want %v; stderr: %q", got, tt.wantNote, stderr)
			}
			if tt.wantHint != "" && !strings.Contains(stderr, tt.wantHint) {
				t.Errorf("stderr lacks %q: %q", tt.wantHint, stderr)
			}
			if tt.wantHint == "" && strings.Contains(stderr, "did you mean") {
				t.Errorf("unexpected hint: %q", stderr)
			}
			if strings.Contains(stdout, "soroauth-explain:") || strings.Contains(stdout, "is not testnet or public") {
				t.Errorf("diagnostic leaked onto stdout: %q", stdout)
			}
			labelled := strings.Contains(stdout, "asset    = native") || strings.Contains(stdout, `"value": "native"`)
			if labelled != tt.wantLabel {
				t.Errorf("labelled %v, want %v", labelled, tt.wantLabel)
			}
		})
	}
}

func TestCLIUsage(t *testing.T) {
	e := loadEntry(t, "built_unknown_function")
	tests := []struct {
		name string
		args []string
		code int
	}{
		{"no_entry", nil, exitUsage},
		{"unknown_flag", []string{"--entry", e.EntryXDR, "--bogus"}, exitUsage},
		{"stray_argument", []string{"--entry", e.EntryXDR, "extra"}, exitUsage},
		{"unknown_subcommand", []string{"frobnicate"}, exitUsage},
		{"bad_base64", []string{"--entry", "!!!"}, exitError},
		{"bad_xdr", []string{"--entry", "AAAA"}, exitError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, errOut, code := runCLI(t, "", tt.args...)
			if code != tt.code || out != "" || errOut == "" {
				t.Fatalf("code %d (want %d), stdout %q, stderr %q", code, tt.code, out, errOut)
			}
		})
	}
	for _, h := range []string{"help", "-h", "--help"} {
		out, _, code := runCLI(t, "", h)
		if code != exitOK || !strings.Contains(out, "usage:") {
			t.Fatalf("%s: code %d", h, code)
		}
	}
}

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

func entryWithArg(t testing.TB, arg xdr.ScVal) string {
	t.Helper()
	id := xdr.ContractId{1}
	entry := xdr.SorobanAuthorizationEntry{
		Credentials: xdr.SorobanCredentials{Type: xdr.SorobanCredentialsTypeSorobanCredentialsSourceAccount},
		RootInvocation: xdr.SorobanAuthorizedInvocation{Function: xdr.SorobanAuthorizedFunction{
			Type: xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeContractFn,
			ContractFn: &xdr.InvokeContractArgs{
				ContractAddress: xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeContract, ContractId: &id},
				FunctionName:    "f",
				Args:            []xdr.ScVal{arg},
			},
		}},
	}
	b64, err := xdr.MarshalBase64(entry)
	if err != nil {
		t.Fatal(err)
	}
	return b64
}

func TestDecodeDepthLimit(t *testing.T) {
	// Find the deepest nesting that decodes, and check the next level is
	// refused as a limit rather than as malformed input.
	deepest := -1
	for levels := 0; levels <= maxDecodeDepth; levels++ {
		if _, err := decodeEntry(entryWithArg(t, nestedVec(levels))); err != nil {
			if !errors.Is(err, errDecodeLimit) {
				t.Fatalf("%d levels: err = %v, want errDecodeLimit", levels, err)
			}
			break
		}
		deepest = levels
	}
	if deepest < 0 || deepest >= maxDecodeDepth {
		t.Fatalf("deepest decodable nesting = %d; the %d-level limit never bit", deepest, maxDecodeDepth)
	}
	t.Logf("deepest decodable vector nesting under MaxDepth %d: %d levels", maxDecodeDepth, deepest)

	// The same entry decodes under the SDK default, so it is this tool's
	// limit that refuses it, not malformed bytes.
	var entry xdr.SorobanAuthorizationEntry
	if err := xdr.SafeUnmarshalBase64(entryWithArg(t, nestedVec(deepest+1)), &entry); err != nil {
		t.Fatalf("SDK default refused it too: %v", err)
	}

	_, errOut, code := runCLI(t, "", "--entry", entryWithArg(t, nestedVec(deepest+1)))
	if code != exitError || !strings.Contains(errOut, "nesting exceeds the 64-level limit") {
		t.Fatalf("CLI: code %d, stderr %q", code, errOut)
	}
}

// TestDecodeLengthLimitComesFirst: an over-long input is refused by length
// before base64 is touched. The input is not valid base64, so any other
// ordering would report a base64 error instead.
func TestDecodeLengthLimitComesFirst(t *testing.T) {
	max := base64.StdEncoding.EncodedLen(maxDecodeBytes)
	_, err := decodeEntry(strings.Repeat("!", max+1))
	if !errors.Is(err, errDecodeLimit) {
		t.Fatalf("over limit: err = %v, want errDecodeLimit", err)
	}
	_, err = decodeEntry(strings.Repeat("!", max))
	if err == nil || errors.Is(err, errDecodeLimit) {
		t.Fatalf("at limit: err = %v, want a base64 error, not the length limit", err)
	}
	// A valid encoding of exactly maxDecodeBytes passes the length check
	// and fails only as XDR.
	_, err = decodeEntry(base64.StdEncoding.EncodeToString(make([]byte, maxDecodeBytes)))
	if errors.Is(err, errDecodeLimit) {
		t.Fatalf("exactly %d bytes: refused by length", maxDecodeBytes)
	}
}

// TestCompletionSpecMatchesFlags: for each command, every registered flag is
// in the completion spec, and the spec has nothing that is not registered.
func TestCompletionSpecMatchesFlags(t *testing.T) {
	explainFS, _ := newExplainFlagSet(&bytes.Buffer{})
	completionsFS, _ := newCompletionsFlagSet(&bytes.Buffer{})
	reviewFS, _ := newReviewFlagSet(&bytes.Buffer{})
	for name, tc := range map[string]struct {
		fs   *flag.FlagSet
		spec []flagSpec
	}{
		"explain":     {explainFS, completionFlags},
		"completions": {completionsFS, completionsFlags},
		"review":      {reviewFS, reviewCompletionFlags},
	} {
		t.Run(name, func(t *testing.T) {
			var registered, spec []string
			tc.fs.VisitAll(func(f *flag.Flag) { registered = append(registered, f.Name) })
			for _, f := range tc.spec {
				spec = append(spec, f.name)
				fl := tc.fs.Lookup(f.name)
				if fl == nil {
					continue
				}
				_, isBool := fl.Value.(interface{ IsBoolFlag() bool })
				if isBool != f.isBool {
					t.Errorf("--%s: spec isBool %v, flag isBool %v", f.name, f.isBool, isBool)
				}
				if fl.Usage != f.desc {
					t.Errorf("--%s: spec description %q differs from flag usage %q", f.name, f.desc, fl.Usage)
				}
			}
			sort.Strings(registered)
			sort.Strings(spec)
			if strings.Join(registered, ",") != strings.Join(spec, ",") {
				t.Fatalf("registered flags %v, completion spec %v", registered, spec)
			}
		})
	}
}

// TestCompletionsDispatch runs the subcommand through the real dispatcher.
func TestCompletionsDispatch(t *testing.T) {
	for _, sh := range shells {
		t.Run(sh, func(t *testing.T) {
			out, errOut, code := runCLI(t, "", "completions", "--shell", sh)
			if code != exitOK || errOut != "" {
				t.Fatalf("code %d, stderr %q", code, errOut)
			}
			for _, f := range append(append(append([]flagSpec{}, completionFlags...), completionsFlags...), reviewCompletionFlags...) {
				if !strings.Contains(out, f.name) {
					t.Errorf("script omits --%s", f.name)
				}
			}
			for _, sc := range subcommands {
				if !strings.Contains(out, sc.name) {
					t.Errorf("script omits subcommand %s", sc.name)
				}
			}
			again, _, _ := runCLI(t, "", "completions", "--shell", sh)
			if again != out {
				t.Error("script differs between runs")
			}
		})
	}
	for name, args := range map[string][]string{
		"no_shell":      {"completions"},
		"unknown_shell": {"completions", "--shell", "tcsh"},
		"stray":         {"completions", "--shell", "bash", "extra"},
		"unknown_flag":  {"completions", "--entry", "x"},
	} {
		t.Run(name, func(t *testing.T) {
			out, errOut, code := runCLI(t, "", args...)
			if code != exitUsage || out != "" || errOut == "" {
				t.Fatalf("code %d, stdout %q, stderr %q", code, out, errOut)
			}
		})
	}
	if out, _, _ := runCLI(t, "", "help"); !strings.Contains(out, "completions --shell bash|zsh|fish") {
		t.Error("usage does not mention completions")
	}
}

func script(t *testing.T, sh string) string {
	t.Helper()
	out, _, code := runCLI(t, "", "completions", "--shell", sh)
	if code != exitOK {
		t.Fatalf("completions --shell %s: code %d", sh, code)
	}
	path := filepath.Join(t.TempDir(), "completion."+sh)
	if err := os.WriteFile(path, []byte(out), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// requireShell finds a shell. A missing shell is a skip, reported as such,
// unless SOROAUTH_REQUIRE_SHELLS=1, which CI sets so that a script it
// advertises can never pass unverified.
func requireShell(t *testing.T, sh string) string {
	t.Helper()
	bin, err := exec.LookPath(sh)
	if err == nil {
		return bin
	}
	if os.Getenv("SOROAUTH_REQUIRE_SHELLS") == "1" {
		t.Fatalf("%s is not installed and SOROAUTH_REQUIRE_SHELLS=1", sh)
	}
	t.Skipf("%s is not installed; set SOROAUTH_REQUIRE_SHELLS=1 to make this a failure", sh)
	return ""
}

// TestCompletionsSyntax parses each script with its own shell.
func TestCompletionsSyntax(t *testing.T) {
	for _, sh := range shells {
		t.Run(sh, func(t *testing.T) {
			bin := requireShell(t, sh)
			if out, err := exec.Command(bin, "-n", script(t, sh)).CombinedOutput(); err != nil {
				t.Fatalf("%s -n: %v\n%s", sh, err, out)
			}
		})
	}
}

// TestBashCompletionBehaviour sources the bash script and asks it for
// completions at several positions.
func TestBashCompletionBehaviour(t *testing.T) {
	bash := requireShell(t, "bash")
	path := script(t, "bash")
	tests := []struct {
		words string
		cword int
		want  string
	}{
		{`soroauth-explain ""`, 1, "--entry --envelope --network --asset --rpc --json --strict review completions version help"},
		{`soroauth-explain --network ""`, 2, "testnet public"},
		{`soroauth-explain --network t`, 2, "testnet"},
		{`soroauth-explain --entry ""`, 2, ""},
		{`soroauth-explain --envelope ""`, 2, ""},
		{`soroauth-explain --json ""`, 2, "--entry --envelope --network --asset --rpc --json --strict"},
		{`soroauth-explain completions ""`, 2, "--shell"},
		{`soroauth-explain review ""`, 2, "--preimage --payload --network --asset --json --strict"},
		{`soroauth-explain review --network ""`, 3, "testnet public"},
		{`soroauth-explain review --preimage ""`, 3, ""},
		{`soroauth-explain completions --shell ""`, 3, "bash zsh fish"},
	}
	for _, tt := range tests {
		t.Run(tt.words, func(t *testing.T) {
			src := `source "$1"; COMP_WORDS=(` + tt.words + `); COMP_CWORD=` + strconv.Itoa(tt.cword) + `; _soroauth_explain; echo "${COMPREPLY[*]}"`
			out, err := exec.Command(bash, "-c", src, "bash", path).CombinedOutput()
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			if got := strings.TrimSpace(string(out)); got != tt.want {
				t.Fatalf("COMPREPLY = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestFishCompletionBehaviour loads the fish script and asks fish itself,
// through `complete -C`, what it would offer.
func TestFishCompletionBehaviour(t *testing.T) {
	fish := requireShell(t, "fish")
	path := script(t, "fish")
	tests := []struct {
		line string
		want string
	}{
		{"soroauth-explain --network ", "public testnet"},
		{"soroauth-explain --", "--asset --entry --envelope --json --network --rpc --strict"},
		{"soroauth-explain completions --shell ", "bash fish zsh"},
		{"soroauth-explain completions --", "--shell"},
		{"soroauth-explain review --", "--asset --json --network --payload --preimage --strict"},
		{"soroauth-explain review --network ", "public testnet"},
	}
	for _, tt := range tests {
		t.Run(tt.line, func(t *testing.T) {
			out, err := exec.Command(fish, "--no-config", "-c", `source $argv[1]; complete -C $argv[2]`, path, tt.line).CombinedOutput()
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			var got []string
			for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
				if l != "" {
					got = append(got, strings.SplitN(l, "\t", 2)[0])
				}
			}
			sort.Strings(got)
			if strings.Join(got, " ") != tt.want {
				t.Fatalf("fish offers %q, want %q\nraw:\n%s", strings.Join(got, " "), tt.want, out)
			}
		})
	}
}

// TestReadmeUsage: the README's CLI synopsis is the usage text's synopsis.
func TestReadmeUsage(t *testing.T) {
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	synopsis := strings.SplitN(strings.TrimPrefix(usageText, "usage:\n"), "\n\n", 2)[0]
	var want []string
	for _, l := range strings.Split(synopsis, "\n") {
		want = append(want, strings.TrimPrefix(l, "  "))
	}
	if !strings.Contains(string(readme), "```text\n"+strings.Join(want, "\n")+"\n```") {
		t.Fatalf("README does not contain the CLI synopsis:\n%s", strings.Join(want, "\n"))
	}
}

// fakeRPC is a local Soroban RPC serving getLedgerEntries for a set of
// contracts. Each contract runs a minimal wasm module holding just its spec
// section, so the code hashes to the instance's wasm hash as a real one
// does. It counts the requests it serves.
type fakeRPC struct {
	entries  map[string]string // base64 ledger key -> base64 ledger entry data
	requests int
	fail     bool
	received []*http.Request // every request, with its body in bodies
	bodies   [][]byte
}

func wasmWithSpec(section []byte) []byte {
	leb := func(n int) []byte {
		var out []byte
		for {
			c := byte(n & 0x7f)
			n >>= 7
			if n != 0 {
				out = append(out, c|0x80)
				continue
			}
			return append(out, c)
		}
	}
	name := "contractspecv0"
	body := append(append(leb(len(name)), name...), section...)
	return append(append([]byte("\x00asm\x01\x00\x00\x00\x00"), leb(len(body))...), body...)
}

// noSpec, as a contract's spec in newFakeRPC, serves that contract a valid
// wasm module with no contractspecv0 section at all.
const noSpec = ""

// unreadableSpec, as a contract's spec in newFakeRPC, is a contractspecv0
// section of four 0xff bytes, which does not decode as a spec entry.
const unreadableSpec = "/////w=="

func newFakeRPC(t testing.TB, specs map[string]string) *fakeRPC {
	t.Helper()
	f := &fakeRPC{entries: map[string]string{}}
	put := func(k xdr.LedgerKey, d xdr.LedgerEntryData) {
		kb, err := xdr.MarshalBase64(k)
		if err != nil {
			t.Fatal(err)
		}
		db, err := xdr.MarshalBase64(d)
		if err != nil {
			t.Fatal(err)
		}
		f.entries[kb] = db
	}
	for c, b64 := range specs {
		section, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			t.Fatal(err)
		}
		wasm := wasmWithSpec(section)
		if b64 == noSpec {
			wasm = []byte("\x00asm\x01\x00\x00\x00")
		}
		hash := xdr.Hash(sha256.Sum256(wasm))
		addr, err := soroauth.ParseAddress(c)
		if err != nil {
			t.Fatal(err)
		}
		inst := xdr.ScContractInstance{Executable: xdr.ContractExecutable{Type: xdr.ContractExecutableTypeContractExecutableWasm, WasmHash: &hash}}
		key := xdr.ScVal{Type: xdr.ScValTypeScvLedgerKeyContractInstance}
		put(xdr.LedgerKey{Type: xdr.LedgerEntryTypeContractData, ContractData: &xdr.LedgerKeyContractData{Contract: addr, Key: key, Durability: xdr.ContractDataDurabilityPersistent}},
			xdr.LedgerEntryData{Type: xdr.LedgerEntryTypeContractData, ContractData: &xdr.ContractDataEntry{Contract: addr, Key: key, Durability: xdr.ContractDataDurabilityPersistent,
				Val: xdr.ScVal{Type: xdr.ScValTypeScvContractInstance, Instance: &inst}}})
		put(xdr.LedgerKey{Type: xdr.LedgerEntryTypeContractCode, ContractCode: &xdr.LedgerKeyContractCode{Hash: hash}},
			xdr.LedgerEntryData{Type: xdr.LedgerEntryTypeContractCode, ContractCode: &xdr.ContractCodeEntry{Hash: hash, Code: wasm}})
	}
	return f
}

func (f *fakeRPC) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.requests++
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	f.received = append(f.received, r)
	f.bodies = append(f.bodies, body)
	if f.fail {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	var req struct {
		Params struct {
			Keys []string `json:"keys"`
		} `json:"params"`
	}
	if err := json.Unmarshal(body, &req); err != nil || len(req.Params.Keys) != 1 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var entries []map[string]string
	if d, ok := f.entries[req.Params.Keys[0]]; ok {
		entries = append(entries, map[string]string{"xdr": d})
	}
	json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{"entries": entries}})
}

// TestCLIRPCDisclosesOnlyContracts backs what README.md and SECURITY.md say
// --rpc tells the RPC operator: each request is a getLedgerEntries POST to
// the given URL for one key, either the instance of a contract the input
// calls or a contract code entry, and nothing else. The entry itself, its
// signer, nonce and arguments are never sent.
func TestCLIRPCDisclosesOnlyContracts(t *testing.T) {
	e := loadEntry(t, "spec_set_price")
	entry, err := decodeEntry(e.EntryXDR)
	if err != nil {
		t.Fatal(err)
	}
	called := map[string]bool{}
	for _, c := range spec.Contracts(entry) {
		called[c] = true
	}
	f := newFakeRPC(t, e.Specs)
	srv := httptest.NewServer(f)
	defer srv.Close()
	if _, errOut, code := runCLI(t, "", "--entry", e.EntryXDR, "--network", "testnet", "--rpc", srv.URL+"/rpc"); code != exitOK {
		t.Fatalf("code %d, stderr %q", code, errOut)
	}
	if len(f.received) == 0 || len(f.received) != 2*len(called) {
		t.Fatalf("%d requests for %d contracts, want one instance and one code request each", len(f.received), len(called))
	}
	instances, codes := map[string]bool{}, 0
	for i, r := range f.received {
		if r.Method != http.MethodPost || r.URL.Path != "/rpc" || r.URL.RawQuery != "" {
			t.Fatalf("request %d: %s %s", i, r.Method, r.URL)
		}
		var req struct {
			JSONRPC string `json:"jsonrpc"`
			ID      int    `json:"id"`
			Method  string `json:"method"`
			Params  struct {
				Keys []string `json:"keys"`
			} `json:"params"`
		}
		d := json.NewDecoder(bytes.NewReader(f.bodies[i]))
		d.DisallowUnknownFields()
		if err := d.Decode(&req); err != nil {
			t.Fatalf("request %d carries more than a getLedgerEntries call: %v\n%s", i, err, f.bodies[i])
		}
		if req.JSONRPC != "2.0" || req.Method != "getLedgerEntries" || len(req.Params.Keys) != 1 {
			t.Fatalf("request %d: %s", i, f.bodies[i])
		}
		var key xdr.LedgerKey
		if err := xdr.SafeUnmarshalBase64(req.Params.Keys[0], &key); err != nil {
			t.Fatalf("request %d: key: %v", i, err)
		}
		switch key.Type {
		case xdr.LedgerEntryTypeContractData:
			c, err := soroauth.FormatAddress(key.ContractData.Contract)
			if err != nil || !called[c] || key.ContractData.Key.Type != xdr.ScValTypeScvLedgerKeyContractInstance {
				t.Fatalf("request %d asks for %s key %v, not the instance of a called contract", i, c, key.ContractData.Key.Type)
			}
			instances[c] = true
		case xdr.LedgerEntryTypeContractCode:
			codes++
		default:
			t.Fatalf("request %d asks for a %v entry", i, key.Type)
		}
		if bytes.Contains(f.bodies[i], []byte(e.EntryXDR)) {
			t.Fatalf("request %d carries the entry", i)
		}
	}
	if len(instances) != len(called) || codes != len(called) {
		t.Fatalf("instances %v, %d code requests, for %d contracts", instances, codes, len(called))
	}
}

// TestCLIRPC covers the four rules on --rpc (brief section 6.8).
func TestCLIRPC(t *testing.T) {
	e := loadEntry(t, "spec_set_price")
	named, err := snapshot.Read(snapshotsDir, e.Name, "txt")
	if err != nil {
		t.Fatal(err)
	}
	bare := e
	bare.Specs = nil
	offline, err := snapshot.Render(bare)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("offline_by_default", func(t *testing.T) {
		f := newFakeRPC(t, e.Specs)
		srv := httptest.NewServer(f)
		defer srv.Close()
		out, _, code := runCLI(t, "", "--entry", e.EntryXDR, "--network", "testnet")
		if code != exitOK || out != string(offline["txt"]) || f.requests != 0 {
			t.Fatalf("code %d, requests %d\n%s", code, f.requests, out)
		}
	})
	t.Run("names_with_rpc", func(t *testing.T) {
		f := newFakeRPC(t, e.Specs)
		srv := httptest.NewServer(f)
		defer srv.Close()
		out, errOut, code := runCLI(t, "", "--entry", e.EntryXDR, "--network", "testnet", "--rpc", srv.URL)
		if code != exitOK || out != string(named) || errOut != "" || f.requests == 0 {
			t.Fatalf("code %d, requests %d, stderr %q\n%s", code, f.requests, errOut, out)
		}
	})
	// A spec-named call is partial, so --strict must still fail on it.
	t.Run("strict_not_satisfied_by_a_spec", func(t *testing.T) {
		srv := httptest.NewServer(newFakeRPC(t, e.Specs))
		defer srv.Close()
		out, errOut, code := runCLI(t, "", "--entry", e.EntryXDR, "--network", "testnet", "--rpc", srv.URL, "--strict")
		if code != exitNotDecoded || !strings.Contains(out, "named by the spec") || !strings.Contains(errOut, "partial, not decoded") {
			t.Fatalf("code %d, stderr %q\n%s", code, errOut, out)
		}
	})
	t.Run("failed_fetch_degrades", func(t *testing.T) {
		f := newFakeRPC(t, e.Specs)
		f.fail = true
		srv := httptest.NewServer(f)
		defer srv.Close()
		out, errOut, code := runCLI(t, "", "--entry", e.EntryXDR, "--network", "testnet", "--rpc", srv.URL)
		if code != exitOK || out != string(offline["txt"]) || !strings.Contains(errOut, "--rpc: no spec for") ||
			strings.Contains(errOut, "publishes no contract spec") {
			t.Fatalf("code %d, stderr %q\n%s", code, errOut, out)
		}
	})
	// A contract whose code is fetched but declares no interface is reported
	// apart from a failed fetch (backlog item 43), and renders as offline.
	t.Run("no_spec_is_reported_distinctly", func(t *testing.T) {
		specs := map[string]string{}
		for c := range e.Specs {
			specs[c] = noSpec
		}
		f := newFakeRPC(t, specs)
		srv := httptest.NewServer(f)
		defer srv.Close()
		out, errOut, code := runCLI(t, "", "--entry", e.EntryXDR, "--network", "testnet", "--rpc", srv.URL)
		if code != exitOK || out != string(offline["txt"]) || f.requests == 0 {
			t.Fatalf("code %d, requests %d, stderr %q\n%s", code, f.requests, errOut, out)
		}
		for c := range specs {
			want := "soroauth-explain: --rpc: " + c + " publishes no contract spec; its arguments stay unnamed\n"
			if !strings.Contains(errOut, want) {
				t.Errorf("stderr lacks %q:\n%s", want, errOut)
			}
		}
		if strings.Contains(errOut, "no spec for") {
			t.Errorf("a spec-less contract was reported as a failed fetch:\n%s", errOut)
		}
	})
	// A contract whose spec section is there but does not decode is reported
	// apart from both a failed fetch and an absent spec, with the decode
	// error kept, and renders as offline.
	t.Run("unreadable_spec_is_reported_distinctly", func(t *testing.T) {
		specs := map[string]string{}
		for c := range e.Specs {
			specs[c] = unreadableSpec
		}
		f := newFakeRPC(t, specs)
		srv := httptest.NewServer(f)
		defer srv.Close()
		out, errOut, code := runCLI(t, "", "--entry", e.EntryXDR, "--network", "testnet", "--rpc", srv.URL)
		if code != exitOK || out != string(offline["txt"]) || f.requests == 0 {
			t.Fatalf("code %d, requests %d, stderr %q\n%s", code, f.requests, errOut, out)
		}
		for c := range specs {
			want := "soroauth-explain: --rpc: " + c + " publishes code or a contract spec this tool cannot read; its arguments stay unnamed: spec: " + c + ": spec: decode entry: "
			if !strings.Contains(errOut, want) {
				t.Errorf("stderr lacks %q:\n%s", want, errOut)
			}
		}
		if strings.Contains(errOut, "no spec for") || strings.Contains(errOut, "publishes no contract spec") {
			t.Errorf("an unreadable spec was reported as a failed fetch or an absent spec:\n%s", errOut)
		}
	})
	t.Run("unreachable_degrades", func(t *testing.T) {
		srv := httptest.NewServer(newFakeRPC(t, e.Specs))
		url := srv.URL
		srv.Close()
		out, _, code := runCLI(t, "", "--entry", e.EntryXDR, "--network", "testnet", "--rpc", url, "--json")
		if code != exitOK || out != string(offline["json"]) {
			t.Fatalf("code %d\n%s", code, out)
		}
	})
	t.Run("bad_url_is_usage", func(t *testing.T) {
		for _, u := range []string{"soroban-testnet.stellar.org", "ftp://x", "https://", "::"} {
			out, errOut, code := runCLI(t, "", "--entry", e.EntryXDR, "--rpc", u)
			if code != exitUsage || out != "" || !strings.Contains(errOut, "--rpc") {
				t.Fatalf("%q: code %d, stdout %q, stderr %q", u, code, out, errOut)
			}
		}
	})
	t.Run("help_says_it_uses_the_network", func(t *testing.T) {
		out, _, _ := runCLI(t, "", "--help")
		for _, want := range []string{"--rpc", "makes network", "requests (getLedgerEntries) to that URL", "Without --rpc, nothing is sent anywhere"} {
			if !strings.Contains(out, want) {
				t.Errorf("usage lacks %q", want)
			}
		}
	})
}

// envelopeWithAuth wraps one invocation and its entries in a v1 envelope.
func envelopeWithAuth(t testing.TB, fn xdr.InvokeContractArgs, auth ...xdr.SorobanAuthorizationEntry) string {
	t.Helper()
	k := xdr.Uint256{9}
	env := xdr.TransactionEnvelope{Type: xdr.EnvelopeTypeEnvelopeTypeTx, V1: &xdr.TransactionV1Envelope{Tx: xdr.Transaction{
		SourceAccount: xdr.MuxedAccount{Type: xdr.CryptoKeyTypeKeyTypeEd25519, Ed25519: &k},
		Fee:           100,
		SeqNum:        1,
		Memo:          xdr.Memo{Type: xdr.MemoTypeMemoNone},
		Cond:          xdr.Preconditions{Type: xdr.PreconditionTypePrecondNone},
		Operations: []xdr.Operation{{Body: xdr.OperationBody{
			Type: xdr.OperationTypeInvokeHostFunction,
			InvokeHostFunctionOp: &xdr.InvokeHostFunctionOp{
				HostFunction: xdr.HostFunction{Type: xdr.HostFunctionTypeHostFunctionTypeInvokeContract, InvokeContract: &fn},
				Auth:         auth,
			},
		}}},
	}}}
	b64, err := xdr.MarshalBase64(env)
	if err != nil {
		t.Fatal(err)
	}
	return b64
}

// TestCLIEnvelope covers --envelope: exactly one input flag, stdin and the
// trimming rule, --strict on the envelope's floor, and this tool's decode
// limits applied to an envelope as to an entry.
func TestCLIEnvelope(t *testing.T) {
	withAsset := loadEntry(t, "envelope_testnet_fee_bump_transfer_with_asset")
	want, err := snapshot.Read(snapshotsDir, withAsset.Name, "txt")
	if err != nil {
		t.Fatal(err)
	}
	asset := withAsset.Assets[0]
	entry := loadEntry(t, "built_unknown_function")

	t.Run("exactly_one_input", func(t *testing.T) {
		out, errOut, code := runCLI(t, "", "--entry", entry.EntryXDR, "--envelope", withAsset.EnvelopeXDR)
		if code != exitUsage || out != "" || !strings.Contains(errOut, "exactly one of --entry and --envelope") {
			t.Fatalf("code %d, stdout %q, stderr %q", code, out, errOut)
		}
	})
	t.Run("stdin", func(t *testing.T) {
		out, errOut, code := runCLI(t, withAsset.EnvelopeXDR+"\r\n", "--envelope", "-", "--network", "testnet", "--asset", asset)
		if code != exitOK || out != string(want) {
			t.Fatalf("code %d, stderr %q\n%s", code, errOut, out)
		}
	})
	t.Run("strict", func(t *testing.T) {
		if !strings.HasPrefix(string(want), "Transaction envelope [decoded]") {
			t.Fatalf("the case is not decoded with its asset:\n%s", want)
		}
		if _, _, code := runCLI(t, "", "--envelope", withAsset.EnvelopeXDR, "--network", "testnet", "--asset", asset, "--strict"); code != exitOK {
			t.Fatalf("decoded envelope under --strict: code %d", code)
		}
		out, errOut, code := runCLI(t, "", "--envelope", withAsset.EnvelopeXDR, "--network", "testnet", "--strict")
		if code != exitNotDecoded || !strings.Contains(errOut, "not decoded") || !strings.Contains(out, "Not determined:") {
			t.Fatalf("without the asset under --strict: code %d, stderr %q", code, errOut)
		}
	})
	t.Run("an_entry_is_not_an_envelope", func(t *testing.T) {
		out, errOut, code := runCLI(t, "", "--envelope", entry.EntryXDR)
		if code != exitError || out != "" || !strings.Contains(errOut, "decode envelope") {
			t.Fatalf("code %d, stdout %q, stderr %q", code, out, errOut)
		}
	})
	t.Run("length_limit", func(t *testing.T) {
		_, err := decodeEnvelope(strings.Repeat("!", base64.StdEncoding.EncodedLen(maxDecodeBytes)+1))
		if !errors.Is(err, errDecodeLimit) {
			t.Fatalf("err = %v, want errDecodeLimit", err)
		}
	})
	t.Run("depth_limit", func(t *testing.T) {
		id := xdr.ContractId{1}
		fn := xdr.InvokeContractArgs{
			ContractAddress: xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeContract, ContractId: &id},
			FunctionName:    "f",
			Args:            []xdr.ScVal{nestedVec(maxDecodeDepth)},
		}
		b64 := envelopeWithAuth(t, fn)
		var env xdr.TransactionEnvelope
		if err := xdr.SafeUnmarshalBase64(b64, &env); err != nil {
			t.Fatalf("SDK default refused it: %v", err)
		}
		_, errOut, code := runCLI(t, "", "--envelope", b64)
		if code != exitError || !strings.Contains(errOut, "nesting exceeds the 64-level limit") {
			t.Fatalf("code %d, stderr %q", code, errOut)
		}
	})
}

// TestCLIEnvelopeRPC: --rpc looks up the contracts an envelope invokes
// directly and through its entries, and stays offline without the flag.
func TestCLIEnvelopeRPC(t *testing.T) {
	e := loadEntry(t, "spec_set_price")
	var entry xdr.SorobanAuthorizationEntry
	if err := xdr.SafeUnmarshalBase64(e.EntryXDR, &entry); err != nil {
		t.Fatal(err)
	}
	b64 := envelopeWithAuth(t, *entry.RootInvocation.Function.ContractFn, entry)

	f := newFakeRPC(t, e.Specs)
	srv := httptest.NewServer(f)
	defer srv.Close()
	out, _, code := runCLI(t, "", "--envelope", b64, "--network", "testnet")
	if code != exitOK || f.requests != 0 || strings.Contains(out, "named by the spec") {
		t.Fatalf("offline: code %d, requests %d", code, f.requests)
	}
	out, errOut, code := runCLI(t, "", "--envelope", b64, "--network", "testnet", "--rpc", srv.URL, "--strict")
	if code != exitNotDecoded || f.requests == 0 || errOut == "" {
		t.Fatalf("with --rpc: code %d, requests %d, stderr %q", code, f.requests, errOut)
	}
	// The invocation and the entry are both named.
	if n := strings.Count(out, "named by the spec the contract publishes"); n != 2 {
		t.Fatalf("named %d calls, want 2\n%s", n, out)
	}
	if got := envelopeContracts(xdr.TransactionEnvelope{}); len(got) != 0 {
		t.Fatalf("empty envelope lists %v", got)
	}
}

// failingReader is stdin that cannot be read.
type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("device unplugged") }

// TestCLIFailurePaths: every way the explain command can fail after its
// flags parse exits non-zero with nothing on stdout, so a caller piping
// stdout into a parser never reads a partial result (SECURITY.md).
func TestCLIFailurePaths(t *testing.T) {
	t.Run("stdin_read_error", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := run([]string{"--entry", "-"}, failingReader{}, &out, &errOut)
		if code != exitError || out.Len() != 0 || !strings.Contains(errOut.String(), "read stdin: device unplugged") {
			t.Fatalf("code %d, stdout %q, stderr %q", code, out.String(), errOut.String())
		}
	})

	// The decoder's depth limit bites before Explain's, so a deep entry never
	// reaches Explain. A wide one does: it decodes well under the size limit,
	// then has more nodes than explain.DefaultMaxNodes, and that refusal must
	// not reach stdout.
	args := make([]xdr.ScVal, explain.DefaultMaxNodes)
	for i := range args {
		u := xdr.Uint32(i)
		args[i] = xdr.ScVal{Type: xdr.ScValTypeScvU32, U32: &u}
	}
	id := xdr.ContractId{1}
	wide, err := xdr.MarshalBase64(xdr.SorobanAuthorizationEntry{
		Credentials: xdr.SorobanCredentials{Type: xdr.SorobanCredentialsTypeSorobanCredentialsSourceAccount},
		RootInvocation: xdr.SorobanAuthorizedInvocation{Function: xdr.SorobanAuthorizedFunction{
			Type: xdr.SorobanAuthorizedFunctionTypeSorobanAuthorizedFunctionTypeContractFn,
			ContractFn: &xdr.InvokeContractArgs{
				ContractAddress: xdr.ScAddress{Type: xdr.ScAddressTypeScAddressTypeContract, ContractId: &id},
				FunctionName:    "f",
				Args:            args,
			},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeEntry(wide); err != nil {
		t.Fatalf("the case must decode to reach Explain: %v", err)
	}
	for name, format := range map[string][]string{"text": nil, "json": {"--json"}, "strict": {"--strict"}} {
		t.Run("explain_refuses_"+name, func(t *testing.T) {
			out, errOut, code := runCLI(t, "", append([]string{"--entry", wide}, format...)...)
			if code != exitError || out != "" || !strings.Contains(errOut, explain.ErrNodeLimit.Error()) {
				t.Fatalf("code %d, stdout %q, stderr %q", code, out, errOut)
			}
		})
	}
}

// TestCLIHelpAfterFlags: -h or --help anywhere on the explain command line
// prints the usage and exits 0 without explaining anything, even when an
// entry is also given.
func TestCLIHelpAfterFlags(t *testing.T) {
	e := loadEntry(t, "built_native_sac_transfer")
	for _, h := range []string{"-h", "--help"} {
		t.Run(h, func(t *testing.T) {
			out, errOut, code := runCLI(t, "", "--json", "--entry", e.EntryXDR, h)
			if code != exitOK || out != "" || !strings.Contains(errOut, "--entry") {
				t.Fatalf("code %d, stdout %q, stderr %q", code, out, errOut)
			}
		})
	}
}
