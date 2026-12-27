// Package snapshot is the one place that turns a committed input entry into
// its committed renderings. The generator (cmd/gensnapshots) and the gate
// (snapshot_test.go) both call Render, so they cannot disagree about how a
// case is rendered; they can only disagree about what the code does, which is
// what the gate exists to catch.
package snapshot

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	explain "github.com/soroauth/soroauth-explain"
	"github.com/soroauth/soroauth-explain/internal/xdrlimit"
	"github.com/soroauth/soroauth-explain/render"
	"github.com/soroauth/soroauth-explain/spec"
	soroauth "github.com/soroauth/soroauth-go"
	"github.com/stellar/go-stellar-sdk/xdr"
)

// Formats are the rendering formats every case has a snapshot for, as file
// extensions.
var Formats = []string{"txt", "json"}

// ReviewFormats are the extra formats an authorization-entry case has: its
// signing preimage, as soroauth-go builds it, rendered by render.ReviewText
// and render.ReviewJSON. An envelope case has none; it is not one entry with
// one payload.
var ReviewFormats = []string{"review.txt", "review.json"}

// FormatsFor returns every format the case e has a snapshot for.
func FormatsFor(e Entry) []string {
	if e.EntryXDR == "" {
		return Formats
	}
	return append(append([]string{}, Formats...), ReviewFormats...)
}

// Entry is one input case in testdata/entries. A case is either one
// authorization entry (EntryXDR) or one transaction envelope (EnvelopeXDR),
// never both.
type Entry struct {
	Name              string   `json:"name"`
	Source            string   `json:"source"`
	NetworkPassphrase string   `json:"network_passphrase"`
	Assets            []string `json:"assets,omitempty"` // candidates for explain.WithAssets, as CODE:ISSUER
	// Specs are contract spec sections (spec.Section), base64, keyed by
	// contract address, for explain.WithSpecs.
	Specs       map[string]string `json:"specs,omitempty"`
	SpecSource  string            `json:"spec_source,omitempty"`
	EntryXDR    string            `json:"entry_xdr,omitempty"`
	EnvelopeXDR string            `json:"envelope_xdr,omitempty"`
}

// ParseSpecs decodes an entry's recorded spec sections.
func ParseSpecs(specs map[string]string) (map[string]spec.Spec, error) {
	out := make(map[string]spec.Spec, len(specs))
	for c, b64 := range specs {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return nil, fmt.Errorf("spec for %s: %w", c, err)
		}
		s, err := spec.Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("spec for %s: %w", c, err)
		}
		out[c] = s
	}
	return out, nil
}

// ParseAssets turns CODE:ISSUER strings into assets.
func ParseAssets(labels []string) ([]xdr.Asset, error) {
	out := make([]xdr.Asset, 0, len(labels))
	for _, l := range labels {
		code, issuer, ok := strings.Cut(l, ":")
		if !ok {
			return nil, fmt.Errorf("asset %q is not CODE:ISSUER", l)
		}
		a, err := xdr.NewCreditAsset(code, issuer)
		if err != nil {
			return nil, fmt.Errorf("asset %q: %w", l, err)
		}
		out = append(out, a)
	}
	return out, nil
}

// LoadEntries reads every *.json in dir, sorted by case name.
func LoadEntries(dir string) ([]Entry, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	entries := make([]Entry, 0, len(files))
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var e Entry
		if err := json.Unmarshal(raw, &e); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		if e.Name+".json" != filepath.Base(f) {
			return nil, fmt.Errorf("%s: name %q does not match the file name", f, e.Name)
		}
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	return entries, nil
}

// Render produces a case's rendering in every format, keyed by extension.
//
// An entry that Explain refuses is still a case: its snapshot records the
// refusal, so a change in what is refused is as visible as a change in what
// is said.
//
// Inputs are decoded through xdrlimit.Decode, the CLI's own decoder, so a case
// renders exactly as the CLI renders it. An input refused by a decode limit is
// a case too, and every one of its formats records that refusal, as the CLI
// would print it. Only an input that does not decode for any other reason is
// an error here, because that is a broken fixture rather than a behaviour.
func Render(e Entry) (map[string][]byte, error) {
	if (e.EntryXDR == "") == (e.EnvelopeXDR == "") {
		return nil, fmt.Errorf("%s: a case needs exactly one of entry_xdr and envelope_xdr", e.Name)
	}
	assets, err := ParseAssets(e.Assets)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", e.Name, err)
	}
	specs, err := ParseSpecs(e.Specs)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", e.Name, err)
	}
	opts := []explain.Option{explain.WithNetwork(e.NetworkPassphrase), explain.WithAssets(assets...), explain.WithSpecs(specs)}

	var (
		text   string
		js     []byte
		expErr error
	)
	if e.EnvelopeXDR != "" {
		var env xdr.TransactionEnvelope
		if err := xdrlimit.Decode("envelope", e.EnvelopeXDR, &env); err != nil {
			return decodeRefusal(e, err)
		}
		exp, err := explain.ExplainEnvelope(env, opts...)
		if expErr = err; err == nil {
			text = render.EnvelopeText(exp)
			if js, err = render.EnvelopeJSON(exp); err != nil {
				return nil, fmt.Errorf("%s: %w", e.Name, err)
			}
		}
	} else {
		var entry xdr.SorobanAuthorizationEntry
		if err := xdrlimit.Decode("entry", e.EntryXDR, &entry); err != nil {
			return decodeRefusal(e, err)
		}
		exp, err := explain.Explain(entry, opts...)
		if expErr = err; err == nil {
			text = render.Text(exp)
			if js, err = render.JSON(exp); err != nil {
				return nil, fmt.Errorf("%s: %w", e.Name, err)
			}
		}
	}
	out := map[string][]byte{"txt": []byte(text), "json": js}
	if expErr != nil {
		refuse(out, "txt", "json", expErr)
	}
	if e.EntryXDR == "" {
		return out, nil
	}

	var entry xdr.SorobanAuthorizationEntry
	if err := xdrlimit.Decode("entry", e.EntryXDR, &entry); err != nil {
		return nil, fmt.Errorf("%s: %w", e.Name, err)
	}
	rev, err := review(entry, e.NetworkPassphrase, opts)
	if err != nil {
		refuse(out, "review.txt", "review.json", err)
		return out, nil
	}
	rjs, err := render.ReviewJSON(rev)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", e.Name, err)
	}
	out["review.txt"], out["review.json"] = []byte(render.ReviewText(rev)), rjs
	return out, nil
}

// decodeRefusal turns a decode error into a case's rendering. A decode limit
// is a behaviour, recorded in every format the case has; anything else is a
// broken fixture.
func decodeRefusal(e Entry, err error) (map[string][]byte, error) {
	if !errors.Is(err, xdrlimit.ErrLimit) {
		return nil, fmt.Errorf("%s: %w", e.Name, err)
	}
	out := map[string][]byte{}
	refuse(out, "txt", "json", err)
	if e.EntryXDR != "" {
		refuse(out, "review.txt", "review.json", err)
	}
	return out, nil
}

// ReviewLedger is the expiration a case's preimage is built with when the
// entry carries none of its own, as an unsigned entry may.
const ReviewLedger = 4242

// review builds the preimage soroauth-go would hand a Signer for entry and
// reviews it. The entry's own expiration is used where it has one, so the
// review reads the same ledger the entry's rendering shows.
func review(entry xdr.SorobanAuthorizationEntry, passphrase string, opts []explain.Option) (explain.Review, error) {
	valid := uint32(ReviewLedger)
	if info, err := soroauth.Inspect(entry); err == nil && info.ValidUntilLedger != 0 {
		valid = info.ValidUntilLedger
	}
	pre, err := soroauth.Preimage(entry, valid, passphrase)
	if err != nil {
		return explain.Review{}, err
	}
	payload, err := soroauth.Payload(pre)
	if err != nil {
		return explain.Review{}, err
	}
	return explain.ExplainPreimage(pre, payload, opts...)
}

// refuse records a refusal as a case's rendering in a text and a JSON format.
// A map of one string always marshals, so the JSON error is not checked.
func refuse(out map[string][]byte, txt, js string, err error) {
	refusal, _ := json.MarshalIndent(map[string]string{"error": err.Error()}, "", "  ")
	out[txt] = []byte("error: " + err.Error() + "\n")
	out[js] = append(refusal, '\n')
}

// Path is where a case's snapshot for a format lives.
func Path(dir, name, format string) string {
	return filepath.Join(dir, name+"."+format)
}

// Read returns a committed snapshot. A missing snapshot is
// explain.ErrNoSnapshot: an input nobody has reviewed the rendering of.
func Read(dir, name, format string) ([]byte, error) {
	b, err := os.ReadFile(Path(dir, name, format))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("explain: read snapshot %s.%s: %w", name, format, explain.ErrNoSnapshot)
	}
	return b, err
}

// IndexPath is the generated table of every case, beside the directories it
// describes.
const IndexPath = "testdata/README.md"

// Index renders the table of cases written to IndexPath: each case's name,
// the confidence its rendering reports (or that Explain refused it), the
// network and candidate assets it is explained with, and where its input
// came from. It is generated, never edited: cmd/gensnapshots writes it and
// the snapshot gate compares it, so the table cannot drift from the inputs.
//
// The confidence column is read from the case's JSON rendering, so it says
// what the committed snapshot says and nothing the table derived on its own.
func Index(entries []Entry) ([]byte, error) {
	sorted := append([]Entry(nil), entries...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })

	var b strings.Builder
	b.WriteString("<!-- Generated by `go run ./cmd/gensnapshots`. Do not edit; see CONTRIBUTING.md. -->\n\n")
	b.WriteString("# Snapshot cases\n\n")
	b.WriteString("Every input in `entries/` and the confidence its committed rendering in `snapshots/` reports.\n")
	b.WriteString("Inputs are copied from soroauth-go's golden vectors at the version `go.mod` pins, built by\n")
	b.WriteString("`cmd/gensnapshots`, or taken from a recorded live run; the source column says which.\n")
	b.WriteString("`refused` means `Explain` returned an error, which the snapshot records.\n\n")
	fmt.Fprintf(&b, "%d cases.\n\n", len(sorted))
	b.WriteString("| Case | Confidence | Network | Candidate assets | Source |\n")
	b.WriteString("|---|---|---|---|---|\n")
	for _, e := range sorted {
		out, err := Render(e)
		if err != nil {
			return nil, err
		}
		var r struct {
			Confidence string `json:"confidence"`
			Error      string `json:"error"`
		}
		if err := json.Unmarshal(out["json"], &r); err != nil {
			return nil, fmt.Errorf("%s: read rendering: %w", e.Name, err)
		}
		conf := r.Confidence
		switch {
		case r.Error != "":
			conf = "refused"
		case conf == "":
			return nil, fmt.Errorf("%s: rendering reports no confidence", e.Name)
		}
		assets := "none"
		if len(e.Assets) > 0 {
			assets = "`" + strings.Join(e.Assets, "`, `") + "`"
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s |\n",
			e.Name, conf, networkName(e.NetworkPassphrase), assets, cell(e.Source))
	}
	return []byte(b.String()), nil
}

// networkName shortens the two well-known passphrases; any other is shown
// whole, since a table that guessed a name for it would say more than it knows.
func networkName(passphrase string) string {
	switch passphrase {
	case "Test SDF Network ; September 2015":
		return "testnet"
	case "Public Global Stellar Network ; September 2015":
		return "public"
	case "":
		return "none"
	}
	return cell(passphrase)
}

// cell makes free text safe inside a Markdown table cell: a pipe would end
// the cell and a newline would end the row.
func cell(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "|", "\\|")
	return strings.Join(strings.Fields(s), " ")
}
