package snapshot

import (
	"strings"
	"testing"
)

// TestIndexEscapesCells: a source carrying a pipe or a newline must not
// break the table, and a passphrase that is not a known network is shown
// whole rather than named.
func TestIndexEscapesCells(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"a|b", `a\|b`},
		{"line one\nline two", "line one line two"},
		{`back\slash`, `back\\slash`},
	} {
		if got := cell(c.in); got != c.want {
			t.Errorf("cell(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	if got := networkName("Some Private Net | 2026"); got != `Some Private Net \| 2026` {
		t.Errorf("networkName = %q", got)
	}
}

// TestIndexRefusesUndecodableEntry: a broken fixture is an error, not a row.
func TestIndexRefusesUndecodableEntry(t *testing.T) {
	_, err := Index([]Entry{{Name: "broken", EntryXDR: "not base64"}})
	if err == nil || !strings.Contains(err.Error(), "broken") {
		t.Fatalf("err = %v", err)
	}
}
