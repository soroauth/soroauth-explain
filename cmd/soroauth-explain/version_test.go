package main

import (
	"runtime/debug"
	"strings"
	"testing"
)

// TestVersionText: the text carries exactly what the build information
// records, follows a replace directive, and says "unknown" for anything the
// build did not record rather than inventing a version.
func TestVersionText(t *testing.T) {
	tests := []struct {
		name string
		info *debug.BuildInfo
		ok   bool
		want string
	}{
		{
			name: "installed_at_a_tag",
			info: &debug.BuildInfo{
				Main: debug.Module{Path: "github.com/soroauth/soroauth-explain", Version: "v0.2.0"},
				Deps: []*debug.Module{
					{Path: "github.com/stellar/go-stellar-sdk", Version: "v0.9.0"},
					{Path: "github.com/soroauth/soroauth-go", Version: "v0.1.0"},
				},
			},
			ok:   true,
			want: "soroauth-explain v0.2.0\ngithub.com/soroauth/soroauth-go v0.1.0\ngithub.com/stellar/go-stellar-sdk v0.9.0\n",
		},
		{
			name: "replaced_dependency",
			info: &debug.BuildInfo{
				Main: debug.Module{Version: "(devel)"},
				Deps: []*debug.Module{
					{Path: "github.com/soroauth/soroauth-go", Version: "v0.1.0", Replace: &debug.Module{Path: "../soroauth-go", Version: ""}},
					{Path: "github.com/stellar/go-stellar-sdk", Version: "v0.9.0", Replace: &debug.Module{Path: "github.com/fork/sdk", Version: "v0.9.1"}},
				},
			},
			ok:   true,
			want: "soroauth-explain (devel)\ngithub.com/soroauth/soroauth-go unknown\ngithub.com/stellar/go-stellar-sdk v0.9.1\n",
		},
		{
			name: "no_build_info",
			ok:   false,
			want: "soroauth-explain unknown\ngithub.com/soroauth/soroauth-go unknown\ngithub.com/stellar/go-stellar-sdk unknown\n",
		},
		{
			name: "ok_but_empty",
			info: &debug.BuildInfo{},
			ok:   true,
			want: "soroauth-explain unknown\ngithub.com/soroauth/soroauth-go unknown\ngithub.com/stellar/go-stellar-sdk unknown\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := versionText(tt.info, tt.ok); got != tt.want {
				t.Fatalf("got\n%s\nwant\n%s", got, tt.want)
			}
		})
	}
}

// TestCLIVersion runs version and --version through the real dispatcher.
func TestCLIVersion(t *testing.T) {
	saved := readBuildInfo
	t.Cleanup(func() { readBuildInfo = saved })
	readBuildInfo = func() (*debug.BuildInfo, bool) {
		return &debug.BuildInfo{
			Main: debug.Module{Version: "v9.9.9"},
			Deps: []*debug.Module{
				{Path: "github.com/soroauth/soroauth-go", Version: "v0.1.0"},
				{Path: "github.com/stellar/go-stellar-sdk", Version: "v0.9.0"},
			},
		}, true
	}
	want := "soroauth-explain v9.9.9\ngithub.com/soroauth/soroauth-go v0.1.0\ngithub.com/stellar/go-stellar-sdk v0.9.0\n"
	for _, arg := range []string{"version", "--version"} {
		t.Run(arg, func(t *testing.T) {
			out, errOut, code := runCLI(t, "", arg)
			if code != exitOK || errOut != "" || out != want {
				t.Fatalf("code %d, stdout %q, stderr %q", code, out, errOut)
			}
		})
	}
	t.Run("stray_argument", func(t *testing.T) {
		out, errOut, code := runCLI(t, "", "--version", "extra")
		if code != exitUsage || out != "" || !strings.Contains(errOut, `unexpected argument "extra"`) {
			t.Fatalf("code %d, stdout %q, stderr %q", code, out, errOut)
		}
	})
}

// TestCLIVersionRealBuildInfo: with the test binary's own build information
// the command still succeeds and names the pinned dependencies' versions as
// go.mod requires them, since a test binary records its dependencies.
func TestCLIVersionRealBuildInfo(t *testing.T) {
	out, errOut, code := runCLI(t, "", "--version")
	if code != exitOK || errOut != "" {
		t.Fatalf("code %d, stderr %q", code, errOut)
	}
	for _, want := range []string{"github.com/soroauth/soroauth-go v0.1.0\n", "github.com/stellar/go-stellar-sdk v0.9.0\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if !strings.HasPrefix(out, "soroauth-explain ") {
		t.Errorf("output does not start with the command name:\n%s", out)
	}
}
