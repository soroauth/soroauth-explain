package main

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// moduleRoot is the repository root, two levels above this package. Tests run
// with the package directory as the working directory.
func moduleRoot(t testing.TB) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("module root not found at %s: %v", root, err)
	}
	return root
}

// copyFile copies src to dst, creating dst's directory.
func copyFile(t testing.TB, src, dst string) {
	t.Helper()
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// generatorInputs are the files run reads from the module root, besides the
// soroauth-go vectors it finds through `go list -m` and the module cache.
var generatorInputs = []string{
	"go.mod",
	"go.sum",
	"spec/testdata/oracle_testnet.wasm",
	"testdata/live/envelopes.json",
	"testdata/live/testnet.json",
}

// scratchModule builds a committed git repository in a temporary directory
// holding only the generator's inputs, so run can be exercised without
// touching the real tree.
func scratchModule(t *testing.T) string {
	t.Helper()
	root := moduleRoot(t)
	dir := t.TempDir()
	git(t, dir, "init", "-q")
	for _, f := range generatorInputs {
		copyFile(t, filepath.Join(root, f), filepath.Join(dir, f))
	}
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "inputs")
	return dir
}

// readTree returns every regular file under dir, keyed by its slash-separated
// path relative to dir.
func readTree(t testing.TB, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		out[filepath.ToSlash(rel)] = b
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestRunRefusesOutsideModuleRoot: without a go.mod in the working directory
// run stops before reading or writing anything.
func TestRunRefusesOutsideModuleRoot(t *testing.T) {
	t.Chdir(t.TempDir())
	err := run()
	if err == nil || !strings.Contains(err.Error(), "module root") {
		t.Fatalf("run outside the module root: err = %v, want a module-root error", err)
	}
}

// TestRunRefusesDirtyTreeBeforeWriting: run on a dirty tree returns an error
// and leaves testdata exactly as it was. checkClean alone is tested in
// TestCheckCleanRefusesDirtyTree; this proves run calls it before it removes
// and rewrites the generated directories, which is the guarantee the
// never-edit-a-snapshot rule depends on (CONTRIBUTING.md, "Snapshots").
func TestRunRefusesDirtyTreeBeforeWriting(t *testing.T) {
	cases := []struct {
		name  string
		dirty func(t *testing.T, dir string)
	}{
		{"untracked file", func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, "stray.txt"), []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{"modified snapshot", func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, snapshotsDir, "keep.txt"), []byte("hand edit\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{"staged change", func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, "staged.txt"), []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
			git(t, dir, "add", "staged.txt")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := scratchModule(t)
			// Committed stand-ins for generated files. A run that wrote
			// anything would remove both, since it rewrites the two
			// directories from scratch.
			for _, f := range []string{filepath.Join(entriesDir, "keep.json"), filepath.Join(snapshotsDir, "keep.txt")} {
				p := filepath.Join(dir, f)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte("committed\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			git(t, dir, "add", "-A")
			git(t, dir, "commit", "-q", "-m", "stand-ins")

			tc.dirty(t, dir)
			before := readTree(t, filepath.Join(dir, "testdata"))

			t.Chdir(dir)
			err := run()
			if err == nil || !strings.Contains(err.Error(), "dirty working tree") {
				t.Fatalf("run on a dirty tree: err = %v, want a dirty-tree refusal", err)
			}
			after := readTree(t, filepath.Join(dir, "testdata"))
			if len(after) != len(before) {
				t.Fatalf("testdata has %d files after the refused run, %d before", len(after), len(before))
			}
			for p, b := range before {
				if !bytes.Equal(after[p], b) {
					t.Errorf("%s changed during a refused run", p)
				}
			}
		})
	}
}

// TestRunReproducesCommittedTestdata regenerates every input and snapshot in
// a scratch copy of the module and requires the result to match the
// committed testdata/entries and testdata/snapshots byte for byte, with no
// file missing and none extra.
//
// It is the drift job in ci.yml ("snapshots are reproducible") run locally,
// with one difference: it compiles the generator from the working tree, so
// a change to a built case that was not followed by `go run
// ./cmd/gensnapshots` fails `go test` before it is pushed. A failure here
// means the committed files no longer say what the code says: regenerate
// them, never edit them.
func TestRunReproducesCommittedTestdata(t *testing.T) {
	if testing.Short() {
		t.Skip("regenerates every snapshot; skipped with -short")
	}
	root := moduleRoot(t)
	dir := scratchModule(t)
	t.Chdir(dir)
	if err := run(); err != nil {
		t.Fatalf("run: %v", err)
	}

	for _, sub := range []string{entriesDir, snapshotsDir} {
		want := readTree(t, filepath.Join(root, sub))
		got := readTree(t, filepath.Join(dir, sub))
		if len(want) == 0 {
			t.Fatalf("no committed files under %s", sub)
		}
		for p, w := range want {
			g, ok := got[p]
			if !ok {
				t.Errorf("%s/%s is committed but the generator no longer writes it", sub, p)
				continue
			}
			if !bytes.Equal(g, w) {
				t.Errorf("%s/%s differs from what the generator writes; run `go run ./cmd/gensnapshots` on a clean tree", sub, p)
			}
		}
		for p := range got {
			if _, ok := want[p]; !ok {
				t.Errorf("the generator writes %s/%s, which is not committed", sub, p)
			}
		}
		t.Logf("%s: %d files reproduced", sub, len(want))
	}
}
