package explain_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/soroauth/soroauth-explain"
	soroauth "github.com/soroauth/soroauth-go"
)

var (
	glossaryList  = regexp.MustCompile("<!-- glossary: ([a-z-]+) -->\n([^\n]*)\n")
	glossarySrc   = regexp.MustCompile("(?s)\\*\\*Source:\\*\\* (.*?)(?:\n\n|\n?$)")
	backtickToken = regexp.MustCompile("`([^`]+)`")
	pathLike      = regexp.MustCompile(`\.(go|md|txt|json)$`)
)

// TestGlossaryMatchesSources keeps docs/GLOSSARY.md honest about where its
// definitions come from. Every file a **Source** line names must exist, in
// this repository or, after "soroauth-go v0.1.0", in the pinned module. Every
// identifier named in parentheses after a file must appear in that file. The
// two listed sets must equal the constants the code reports. And the README
// must link the glossary.
func TestGlossaryMatchesSources(t *testing.T) {
	g := mustRead(t, "docs/GLOSSARY.md")

	lists := map[string]string{}
	for _, m := range glossaryList.FindAllStringSubmatch(g, -1) {
		lists[m[1]] = m[2]
	}
	for name, want := range map[string][]string{
		"confidence": {string(explain.ConfidenceDecoded), string(explain.ConfidencePartial), string(explain.ConfidenceOpaque)},
		"credential-types": {soroauth.CredentialTypeSourceAccount, soroauth.CredentialTypeAddress,
			soroauth.CredentialTypeAddressV2, soroauth.CredentialTypeAddressWithDelegates},
	} {
		quoted := make([]string, len(want))
		for i, w := range want {
			quoted[i] = "`" + w + "`"
		}
		if got, wantLine := lists[name], strings.Join(quoted, ", "); got != wantLine {
			t.Errorf("glossary %s list is %q, want %q", name, got, wantLine)
		}
	}

	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/soroauth/soroauth-go").Output()
	if err != nil {
		t.Fatalf("locate soroauth-go: %v", err)
	}
	depDir := strings.TrimSpace(string(out))

	sources := glossarySrc.FindAllStringSubmatch(g, -1)
	if terms := strings.Count(g, "\n## "); terms < 15 || len(sources) != terms {
		t.Fatalf("found %d Source lines for %d terms; every term needs exactly one", len(sources), terms)
	}
	checked := 0
	for _, s := range sources {
		for _, seg := range strings.Split(s[1], ";") {
			seg = strings.Join(strings.Fields(seg), " ")
			fromDep := false
			var file, content string
			for _, loc := range backtickToken.FindAllStringSubmatchIndex(seg, -1) {
				tok := seg[loc[2]:loc[3]]
				if pathLike.MatchString(tok) {
					fromDep = strings.Contains(seg[:loc[0]], "soroauth-go v0.1.0")
					path := tok
					if fromDep {
						path = filepath.Join(depDir, tok)
					}
					raw, err := os.ReadFile(path)
					if err != nil {
						t.Errorf("glossary cites %s (from soroauth-go: %v), which does not exist", tok, fromDep)
						file, content = "", ""
						continue
					}
					file, content = tok, string(raw)
					checked++
					continue
				}
				if file == "" {
					continue
				}
				ident := strings.TrimSuffix(tok, "…")
				if i := strings.LastIndex(ident, "."); i >= 0 {
					ident = ident[i+1:]
				}
				if !strings.Contains(content, ident) {
					t.Errorf("glossary cites %s in %s, which does not contain it", tok, file)
				}
				checked++
			}
		}
	}
	t.Logf("checked %d cited files and identifiers in %d Source lines", checked, len(sources))

	if !strings.Contains(mustRead(t, "README.md"), "](docs/GLOSSARY.md)") {
		t.Error("README.md does not link docs/GLOSSARY.md")
	}
}
