package explain_test

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/soroauth/soroauth-explain/interfaces"
)

// markedBlock matches a README block introduced by an HTML comment marker,
// `<!-- kind: name -->`, followed by a fenced block (snapshot, example) or a
// bare Markdown table (evidence).
var (
	fencedMarker = regexp.MustCompile("(?s)<!-- (snapshot|example): ([^ ]+) -->\n```[a-z]*\n(.*?)```\n")
	tableMarker  = regexp.MustCompile(`(?s)<!-- evidence: summary-table -->\n((?:\|[^\n]*\n)+)`)
	boldPercent  = regexp.MustCompile(`\*\*(\d+\.\d%)\*\*`)
)

// TestReadmeMatchesSources keeps the README's examples and numbers from
// drifting away from what the code and the evidence say. Each marked
// snapshot block must equal its committed snapshot, the Go example must
// equal ExampleExplain's body (which go test runs and checks), the hit-rate
// table must equal the one in docs/EVIDENCE.md, and every bold percentage in
// the prose must appear in that table.
func TestReadmeMatchesSources(t *testing.T) {
	readme := mustRead(t, "README.md")

	blocks := fencedMarker.FindAllStringSubmatch(readme, -1)
	kinds := map[string]int{}
	for _, b := range blocks {
		kind, name, content := b[1], b[2], b[3]
		kinds[kind]++
		var want string
		switch kind {
		case "snapshot":
			want = mustRead(t, "testdata/snapshots/"+name)
		case "example":
			want = exampleBody(t, name)
		}
		if content != want {
			t.Errorf("README %s block %s differs from its source\n--- README ---\n%s\n--- source ---\n%s", kind, name, content, want)
		}
	}
	if kinds["snapshot"] < 4 || kinds["example"] < 1 {
		t.Fatalf("README markers missing: %v", kinds)
	}

	m := tableMarker.FindStringSubmatch(readme)
	if m == nil {
		t.Fatal("README has no evidence summary table")
	}
	evidence := mustRead(t, "docs/EVIDENCE.md")
	summary := evidence[strings.Index(evidence, "## Summary"):strings.Index(evidence, "## How decoded")]
	var want []string
	for _, l := range strings.Split(summary, "\n") {
		if strings.HasPrefix(l, "|") {
			want = append(want, l)
		}
	}
	if m[1] != strings.Join(want, "\n")+"\n" {
		t.Errorf("README hit-rate table differs from docs/EVIDENCE.md\n--- README ---\n%s--- evidence ---\n%s", m[1], strings.Join(want, "\n"))
	}
	for _, p := range boldPercent.FindAllStringSubmatch(readme, -1) {
		if !strings.Contains(m[1], "("+p[1]+")") {
			t.Errorf("README states %s, which is not in the evidence table", p[1])
		}
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// exampleBody returns the body of an Example function in example_test.go,
// up to its Output comment, with one level of indentation removed.
func exampleBody(t *testing.T, name string) string {
	t.Helper()
	src := mustRead(t, "example_test.go")
	start := strings.Index(src, "func "+name+"() {\n")
	if start < 0 {
		t.Fatalf("no %s in example_test.go", name)
	}
	body := src[start+len("func "+name+"() {\n"):]
	body = body[:strings.Index(body, "\t// Output:")]
	lines := strings.Split(strings.TrimRight(body, "\n"), "\n")
	for i, l := range lines {
		lines[i] = strings.TrimPrefix(l, "\t")
	}
	return strings.Join(lines, "\n") + "\n"
}

// TestBacklogCounts keeps the backlog's summary table in step with its
// items: each section's per-tier counts, and the total.
func TestBacklogCounts(t *testing.T) {
	doc := mustRead(t, "docs/ISSUE_BACKLOG.md")
	parts := regexp.MustCompile(`(?m)^## `).Split(doc, -1)
	tierRe := regexp.MustCompile(`(?m)^\*\*Tier:\*\* (high|medium|low)$`)
	itemRe := regexp.MustCompile(`(?m)^### (\d+)\. `)
	total := map[string]int{}
	next := 1
	for _, sec := range parts[1:] {
		name := strings.SplitN(sec, "\n", 2)[0]
		count := map[string]int{}
		for _, m := range tierRe.FindAllStringSubmatch(sec, -1) {
			count[m[1]]++
			total[m[1]]++
		}
		items := itemRe.FindAllStringSubmatch(sec, -1)
		for _, m := range items {
			if m[1] != strconv.Itoa(next) {
				t.Fatalf("item numbered %s, want %d", m[1], next)
			}
			next++
		}
		if len(items) != count["high"]+count["medium"]+count["low"] {
			t.Errorf("section %q: %d items but %d tiers", name, len(items), count["high"]+count["medium"]+count["low"])
		}
		row := fmt.Sprintf("| %s | %d | %d | %d | %d |", name, count["high"], count["medium"], count["low"], len(items))
		if !strings.Contains(parts[0], row+"\n") {
			t.Errorf("summary table lacks %q", row)
		}
	}
	want := fmt.Sprintf("| **Total** | **%d** | **%d** | **%d** | **%d** |", total["high"], total["medium"], total["low"], next-1)
	if !strings.Contains(parts[0], want) {
		t.Errorf("summary table lacks %q", want)
	}
}

// registryMarker matches the FAQ's list of registered functions.
var registryMarker = regexp.MustCompile("<!-- registry: functions -->\n([^\n]*)\n")

// TestFAQMatchesSources keeps docs/FAQ.md from drifting: each marked
// snapshot block must equal its committed snapshot, the list of registered
// functions must be exactly interfaces.SEP41's, in order, and the README must
// link the FAQ.
func TestFAQMatchesSources(t *testing.T) {
	faq := mustRead(t, "docs/FAQ.md")

	blocks := fencedMarker.FindAllStringSubmatch(faq, -1)
	snapshots := 0
	for _, b := range blocks {
		kind, name, content := b[1], b[2], b[3]
		if kind != "snapshot" {
			t.Errorf("FAQ block %s: kind %q is not checked here", name, kind)
			continue
		}
		snapshots++
		if want := mustRead(t, "testdata/snapshots/"+name); content != want {
			t.Errorf("FAQ snapshot block %s differs from its snapshot\n--- FAQ ---\n%s\n--- snapshot ---\n%s", name, content, want)
		}
	}
	if snapshots < 3 {
		t.Fatalf("FAQ has %d marked snapshot blocks, want at least 3", snapshots)
	}

	m := registryMarker.FindStringSubmatch(faq)
	if m == nil {
		t.Fatal("FAQ has no registry marker")
	}
	var names []string
	for _, s := range interfaces.SEP41 {
		names = append(names, "`"+s.Function+"`")
	}
	if want := strings.Join(names, ", "); m[1] != want {
		t.Errorf("FAQ lists registered functions %q, want %q", m[1], want)
	}

	if !strings.Contains(mustRead(t, "README.md"), "](docs/FAQ.md") {
		t.Error("README does not link docs/FAQ.md")
	}
}
