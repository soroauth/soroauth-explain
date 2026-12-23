package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/soroauth/soroauth-explain/internal/snapshot"
	soroauth "github.com/soroauth/soroauth-go"
	"github.com/stellar/go-stellar-sdk/xdr"
)

// payloadOutput is what `soroauth payload` prints for an entry, built with
// the same calls and the same format string as soroauth-go v0.1.0
// cmd/soroauth/payload.go:52-59. TestCLIReviewPipesFromSoroauth checks the
// format against the real binary.
func payloadOutput(t testing.TB, e snapshot.Entry) (out string, ok bool) {
	t.Helper()
	var entry xdr.SorobanAuthorizationEntry
	if err := xdr.SafeUnmarshalBase64(e.EntryXDR, &entry); err != nil {
		t.Fatal(err)
	}
	valid := uint32(snapshot.ReviewLedger)
	if info, err := soroauth.Inspect(entry); err == nil && info.ValidUntilLedger != 0 {
		valid = info.ValidUntilLedger
	}
	pre, err := soroauth.Preimage(entry, valid, e.NetworkPassphrase)
	if err != nil {
		return "", false
	}
	payload, err := soroauth.Payload(pre)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := xdr.MarshalBase64(pre)
	if err != nil {
		t.Fatal(err)
	}
	return "preimage: " + encoded + "\npayload:  " + hex.EncodeToString(payload[:]) + "\n", true
}

// TestCLIReviewMatchesSnapshots pipes every committed case's payload output
// into `review --preimage -` and requires the committed review snapshot. Cases
// that need contract specs are skipped, since review has no --rpc and the CLI
// has no other way to be given a spec; their library review is still gated by
// TestSnapshots.
func TestCLIReviewMatchesSnapshots(t *testing.T) {
	entries, err := snapshot.LoadEntries(entriesDir)
	if err != nil {
		t.Fatal(err)
	}
	ran := 0
	for _, e := range entries {
		if len(e.Specs) > 0 || e.EntryXDR == "" {
			continue // needs a spec, or is a transaction envelope case
		}
		t.Run(e.Name, func(t *testing.T) {
			stdin, ok := payloadOutput(t, e)
			if !ok {
				return // no payload: source-account credentials
			}
			args := []string{"review", "--preimage", "-", "--network", e.NetworkPassphrase}
			for _, a := range e.Assets {
				args = append(args, "--asset", a)
			}
			txt, err := snapshot.Read(snapshotsDir, e.Name, "review.txt")
			if err != nil {
				t.Fatal(err)
			}
			refused := bytes.HasPrefix(txt, []byte("error: "))
			for _, format := range []string{"review.txt", "review.json"} {
				a := args
				if format == "review.json" {
					a = append(append([]string{}, args...), "--json")
				}
				out, errOut, code := runCLI(t, stdin, a...)
				want, err := snapshot.Read(snapshotsDir, e.Name, format)
				if err != nil {
					t.Fatal(err)
				}
				if refused {
					if code != exitError || out != "" || !strings.HasPrefix(string(txt), "error: "+strings.TrimPrefix(errOut, "soroauth-explain review: ")) {
						t.Fatalf("%s: refused case: code %d, stdout %q", format, code, out)
					}
					continue
				}
				if code != exitOK || errOut != "" {
					t.Fatalf("%s: code %d, stderr %q", format, code, errOut)
				}
				if out != string(want) {
					t.Errorf("%s differs from its snapshot:\n%s", format, out)
				}
			}
			ran++
		})
	}
	if ran < 25 {
		t.Fatalf("ran %d review cases, want at least 25", ran)
	}
}

// TestCLIReviewPipesFromSoroauth builds soroauth-go's own CLI at the version
// go.mod pins and pipes its `payload` output straight into `review`. This is
// the shell form of the pairing: soroauth builds the bytes, soroauth-explain
// says what they do.
func TestCLIReviewPipesFromSoroauth(t *testing.T) {
	dir := t.TempDir()
	explainBin := filepath.Join(dir, "soroauth-explain")
	soroauthBin := filepath.Join(dir, "soroauth")
	if out, err := exec.Command("go", "build", "-o", explainBin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	if out, err := exec.Command("go", "build", "-o", soroauthBin, "github.com/soroauth/soroauth-go/cmd/soroauth").CombinedOutput(); err != nil {
		t.Fatalf("go build soroauth: %v\n%s", err, out)
	}

	e := loadEntry(t, "built_native_sac_transfer")
	// The entry's own expiration is 1000; payload is built with the same
	// value, so the output must equal payloadOutput and the snapshot.
	cmd := exec.Command(soroauthBin, "payload", "--entry", e.EntryXDR, "--valid-until", "1000", "--network", "testnet")
	direct, err := cmd.Output()
	if err != nil {
		t.Fatalf("soroauth payload: %v", err)
	}
	if want, _ := payloadOutput(t, e); string(direct) != want {
		t.Fatalf("soroauth payload printed\n%s\nthis test expects\n%s", direct, want)
	}

	want, err := snapshot.Read(snapshotsDir, e.Name, "review.txt")
	if err != nil {
		t.Fatal(err)
	}
	pipe := exec.Command("sh", "-c", `"$SOROAUTH" payload --entry "$ENTRY" --valid-until 1000 --network testnet | "$EXPLAIN" review --preimage - --network testnet --strict`)
	pipe.Env = append(os.Environ(), "SOROAUTH="+soroauthBin, "EXPLAIN="+explainBin, "ENTRY="+e.EntryXDR)
	var stdout, stderr bytes.Buffer
	pipe.Stdout, pipe.Stderr = &stdout, &stderr
	if err := pipe.Run(); err != nil {
		t.Fatalf("pipe: %v\nstderr: %s", err, stderr.String())
	}
	if !bytes.Equal(stdout.Bytes(), want) {
		t.Fatalf("piped review differs from the snapshot:\n%s", stdout.String())
	}

	// The impostor is reviewed, and --strict stops a script from going on
	// to sign it.
	imp := loadEntry(t, "built_impostor_transfer")
	pipe = exec.Command("sh", "-c", `"$SOROAUTH" payload --entry "$ENTRY" --valid-until 1000 --network testnet | "$EXPLAIN" review --preimage - --network testnet --strict`)
	pipe.Env = append(os.Environ(), "SOROAUTH="+soroauthBin, "EXPLAIN="+explainBin, "ENTRY="+imp.EntryXDR)
	stdout.Reset()
	stderr.Reset()
	pipe.Stdout, pipe.Stderr = &stdout, &stderr
	err = pipe.Run()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != exitNotDecoded {
		t.Fatalf("impostor pipe: err %v, want exit %d\nstderr: %s", err, exitNotDecoded, stderr.String())
	}
	if !strings.Contains(stdout.String(), "[partial]") {
		t.Errorf("impostor review was not printed:\n%s", stdout.String())
	}
}

func TestCLIReviewRefusals(t *testing.T) {
	e := loadEntry(t, "built_native_sac_transfer")
	good, _ := payloadOutput(t, e)
	lines := strings.Split(strings.TrimSpace(good), "\n")
	pre := strings.TrimSpace(strings.TrimPrefix(lines[0], "preimage:"))
	payload := strings.TrimSpace(strings.TrimPrefix(lines[1], "payload:"))
	flipped := []byte(payload)
	if flipped[0] == '0' {
		flipped[0] = '1'
	} else {
		flipped[0] = '0'
	}

	for name, tc := range map[string]struct {
		stdin string
		args  []string
		code  int
		want  string
	}{
		"wrong_payload":     {"", []string{"review", "--preimage", pre, "--payload", string(flipped), "--network", "testnet"}, exitError, "is not the hash of this preimage"},
		"wrong_network":     {good, []string{"review", "--preimage", "-", "--network", "public"}, exitError, "bound to a different network"},
		"stdin_disagrees":   {good, []string{"review", "--preimage", "-", "--payload", string(flipped)}, exitError, "differs from the payload on stdin"},
		"no_payload":        {"", []string{"review", "--preimage", pre}, exitUsage, "--payload is required"},
		"no_preimage":       {"", []string{"review"}, exitUsage, "--preimage is required"},
		"short_payload":     {"", []string{"review", "--preimage", pre, "--payload", "abcd"}, exitError, "2 bytes, want 32"},
		"stray_line":        {good + "extra\n", []string{"review", "--preimage", "-"}, exitError, "is not \"preimage: …\""},
		"repeated_preimage": {lines[0] + "\n" + good, []string{"review", "--preimage", "-"}, exitError, "unexpected or repeated"},
		"stray_argument":    {"", []string{"review", "--preimage", pre, "--payload", payload, "extra"}, exitUsage, "unexpected argument"},
		"rpc_is_not_a_flag": {"", []string{"review", "--preimage", pre, "--payload", payload, "--rpc", "https://example.invalid"}, exitUsage, "--rpc"},
	} {
		t.Run(name, func(t *testing.T) {
			out, errOut, code := runCLI(t, tc.stdin, tc.args...)
			if code != tc.code || out != "" || !strings.Contains(errOut, tc.want) {
				t.Fatalf("code %d (want %d), stdout %q, stderr %q (want %q)", code, tc.code, out, errOut, tc.want)
			}
		})
	}

	// A bare preimage on stdin, with --payload, is accepted too.
	out, errOut, code := runCLI(t, pre+"\n", "review", "--preimage", "-", "--payload", payload, "--network", "testnet")
	if code != exitOK || errOut != "" || !strings.HasPrefix(out, "Signing payload: "+payload) {
		t.Fatalf("bare stdin: code %d, stderr %q, stdout %q", code, errOut, out)
	}
}
