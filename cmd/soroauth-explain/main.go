// Command soroauth-explain explains what a Soroban authorization entry
// authorizes, or what a transaction envelope's operations invoke and its
// entries authorize, and says what it could not determine.
//
//	soroauth-explain (--entry | --envelope) <base64|->
//	                 [--network testnet|public|<passphrase>]
//	                 [--asset CODE:ISSUER] [--rpc <url>] [--json] [--strict]
//	soroauth-explain review --preimage <base64|-> [--payload <hex>]
//	                 [--network testnet|public|<passphrase>] [--asset CODE:ISSUER]
//	                 [--json] [--strict]
//	soroauth-explain completions --shell bash|zsh|fish
//	soroauth-explain version | --version
//
// Results go to stdout and diagnostics to stderr, so stdout only ever carries
// a result: a rendering, or nothing.
//
// Exit statuses are listed in one table, exitCodes in exitcodes.go, which
// `soroauth-explain help` prints and the README carries verbatim.
package main

import (
	"fmt"
	"io"
	"os"
)

const usageText = `usage:
  soroauth-explain (--entry | --envelope) <base64|-|@path>
                   [--network testnet|public|<passphrase>]
                   [--asset CODE:ISSUER] [--rpc <url>] [--json] [--strict]
  soroauth-explain review --preimage <base64|-> [--payload <hex>]
                   [--network testnet|public|<passphrase>] [--asset CODE:ISSUER]
                   [--json] [--strict]
  soroauth-explain completions --shell bash|zsh|fish
  soroauth-explain version | --version

Explains what a Soroban authorization entry authorizes, or what each
operation in a transaction envelope invokes and each of its authorization
entries authorizes. Every node is marked decoded, partial or opaque; anything
not decoded is listed under "Not determined".

flags:
  --entry     the entry as base64 XDR, - to read it from stdin, or @path to
              read it from a file
  --envelope  a transaction envelope as base64 XDR, - or @path; give exactly
              one of --entry and --envelope. Stdin and files are read with
              the same size limit and surrounding whitespace trimmed.
  --network   testnet, public, or a network passphrase; without it no
              contract is labelled with an asset
  --asset     a candidate asset as CODE:ISSUER, repeatable. A contract is
              labelled with it only if it is that asset's derived Stellar
              Asset Contract on --network. native needs no flag.
  --rpc       a Soroban RPC URL. When given, this command makes network
              requests (getLedgerEntries) to that URL to fetch the published
              spec of each contract the input calls, and uses it to name
              arguments. It must be https, or http to a loopback IP such as
              127.0.0.1. Named calls stay partial; --strict still fails on
              them. If a fetch fails, the rest is explained as without --rpc.
              Without --rpc, nothing is sent anywhere.
  --json      print the stable JSON rendering instead of text
  --strict    exit 3 unless the explanation is decoded

commands:
  review      explain the preimage a soroauth-go signer is about to sign,
              after checking it against the payload. --preimage - reads the
              output of "soroauth payload" from stdin, so the two pipe:
                soroauth payload --entry <b64> --valid-until <ledger> \
                  --network testnet | soroauth-explain review --preimage - \
                  --network testnet
              It takes --network, --asset, --json and --strict as above, and
              has no --rpc: it never makes a network request.
  completions print a shell completion script (--shell bash|zsh|fish)
  version     print this command's version and the versions of soroauth-go
              and go-stellar-sdk it was built with, from the binary's build
              information (--version is the same); a version the build did
              not record is printed as unknown
  help        print this usage
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run dispatches a command line. Every subcommand is reached from here, and
// the tests call run rather than a subcommand directly, so a subcommand that
// is not dispatched cannot pass its tests.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "review":
			return runReview(args[1:], stdin, stdout, stderr)
		case "completions":
			return runCompletions(args[1:], stdout, stderr)
		case "version", "--version":
			return runVersion(args[1:], stdout, stderr)
		case "help", "-h", "--help":
			fmt.Fprint(stdout, usage())
			return exitOK
		}
	}
	return runExplain(args, stdin, stdout, stderr)
}
