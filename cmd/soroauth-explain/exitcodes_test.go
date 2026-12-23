package main

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// TestExitCodes produces every row of exitCodes from a real command line
// through run, and checks what each status promises about stdout. A row
// with no case here fails the test, so a status cannot be documented
// without being produced, and a case whose status is not in the table
// fails too.
func TestExitCodes(t *testing.T) {
	decoded := loadEntry(t, "built_native_sac_transfer")
	partial := loadEntry(t, "built_impostor_transfer")

	cases := []struct {
		name  string
		code  int
		args  []string
		check func(t *testing.T, stdout, stderr string)
	}{
		{"decoded_under_strict", exitOK, []string{"--entry", decoded.EntryXDR, "--network", "testnet", "--strict"},
			func(t *testing.T, stdout, stderr string) {
				if !strings.Contains(stdout, "[decoded]") || stderr != "" {
					t.Fatalf("stdout %q, stderr %q", stdout, stderr)
				}
			}},
		{"undecodable_entry", exitError, []string{"--entry", "AAAA"},
			func(t *testing.T, stdout, stderr string) {
				if stdout != "" || stderr == "" {
					t.Fatalf("stdout %q, stderr %q", stdout, stderr)
				}
			}},
		{"missing_entry", exitUsage, nil,
			func(t *testing.T, stdout, stderr string) {
				if stdout != "" || !strings.Contains(stderr, "exactly one of --entry and --envelope is required") || !strings.Contains(stderr, exitStatusText()) {
					t.Fatalf("stdout %q, stderr %q", stdout, stderr)
				}
			}},
		{"partial_under_strict", exitNotDecoded, []string{"--entry", partial.EntryXDR, "--network", "testnet", "--strict"},
			func(t *testing.T, stdout, stderr string) {
				if !strings.Contains(stdout, "Not determined:") || !strings.Contains(stderr, "partial, not decoded") {
					t.Fatalf("stdout %q, stderr %q", stdout, stderr)
				}
			}},
	}

	documented := map[int]bool{}
	for _, e := range exitCodes {
		if documented[e.code] {
			t.Fatalf("exit code %d is listed twice", e.code)
		}
		documented[e.code] = true
	}
	produced := map[int]bool{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !documented[tc.code] {
				t.Fatalf("case expects exit %d, which exitCodes does not list", tc.code)
			}
			stdout, stderr, code := runCLI(t, "", tc.args...)
			if code != tc.code {
				t.Fatalf("exit %d, want %d; stderr %q", code, tc.code, stderr)
			}
			produced[code] = true
			tc.check(t, stdout, stderr)
		})
	}
	for _, e := range exitCodes {
		if !produced[e.code] {
			t.Errorf("exit %d (%s) is documented but no case produced it", e.code, e.name)
		}
	}
}

// TestExitCodeNames ties the table to the source: each row's name is the
// constant with that value, and every exit constant the command's code
// refers to is a row. A status returned under a new name, or as a bare
// number, would otherwise be undocumented.
func TestExitCodeNames(t *testing.T) {
	values := map[string]int{"exitOK": exitOK, "exitError": exitError, "exitUsage": exitUsage, "exitNotDecoded": exitNotDecoded}
	inTable := map[string]bool{}
	for _, e := range exitCodes {
		if v, ok := values[e.name]; !ok || v != e.code {
			t.Errorf("row %d names %s, which is not the constant with that value", e.code, e.name)
		}
		inTable[e.name] = true
	}

	ident := regexp.MustCompile(`\bexit[A-Z][A-Za-z]*\b`)
	bareReturn := regexp.MustCompile(`(?m)^\s*return\s+-?\d+\s*$`)
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range ident.FindAllString(string(src), -1) {
			if id == "exitCode" || id == "exitCodes" || id == "exitStatusText" || id == "exitStatusMarkdown" {
				continue
			}
			seen[id] = true
		}
		if m := bareReturn.FindString(string(src)); m != "" {
			t.Errorf("%s returns a bare number (%q); return a named exit status from exitCodes", f, strings.TrimSpace(m))
		}
	}
	var missing []string
	for id := range seen {
		if !inTable[id] {
			missing = append(missing, id)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("exit statuses used in the source but not in exitCodes: %v", missing)
	}
	if len(seen) != len(exitCodes) {
		t.Errorf("source uses %d exit statuses, exitCodes lists %d", len(seen), len(exitCodes))
	}
}

// TestExitCodesPrinted: help prints the table.
func TestExitCodesPrinted(t *testing.T) {
	out, _, code := runCLI(t, "", "help")
	if code != exitOK || !strings.HasSuffix(out, "\n"+exitStatusText()) {
		t.Fatalf("help does not end with the exit-status table (code %d):\n%s", code, out)
	}
}

// TestExitCodesReadme: the README's exit-code table is exitCodes, rendered.
func TestExitCodesReadme(t *testing.T) {
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	want := "<!-- exit-codes -->\n" + exitStatusMarkdown()
	if !strings.Contains(string(readme), want) {
		t.Fatalf("README does not carry the exit-code table; it should contain:\n%s", want)
	}
}
