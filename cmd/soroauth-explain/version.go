package main

import (
	"fmt"
	"io"
	"runtime/debug"
	"strings"
)

// versionModules are the dependencies whose versions decide what this
// command renders: soroauth-go supplies the structure (Inspect,
// FormatAddress) and the SDK the XDR decoding and the Stellar Asset Contract
// ID derivation. A bug report that names all three can be reproduced.
var versionModules = []string{
	"github.com/soroauth/soroauth-go",
	"github.com/stellar/go-stellar-sdk",
}

// readBuildInfo is debug.ReadBuildInfo, replaceable in tests.
var readBuildInfo = debug.ReadBuildInfo

// versionText reports the versions recorded in the binary's build
// information, and nothing else. A version the build did not record is
// printed as "unknown" rather than guessed: `go install ...@v0.2.0` records
// "v0.2.0", a build from a checkout records what the go command derived from
// the repository, and a build without module information records nothing.
func versionText(info *debug.BuildInfo, ok bool) string {
	mainVersion := "unknown"
	deps := map[string]string{}
	if ok && info != nil {
		if info.Main.Version != "" {
			mainVersion = info.Main.Version
		}
		for _, d := range info.Deps {
			v := d.Version
			if d.Replace != nil {
				v = d.Replace.Version
			}
			deps[d.Path] = v
		}
	}
	var b strings.Builder
	b.WriteString("soroauth-explain " + mainVersion + "\n")
	for _, path := range versionModules {
		v := deps[path]
		if v == "" {
			v = "unknown"
		}
		b.WriteString(path + " " + v + "\n")
	}
	return b.String()
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintf(stderr, "soroauth-explain version: unexpected argument %q\n", args[0])
		io.WriteString(stderr, "usage: soroauth-explain version | --version\n")
		return exitUsage
	}
	info, ok := readBuildInfo()
	io.WriteString(stdout, versionText(info, ok))
	return exitOK
}
