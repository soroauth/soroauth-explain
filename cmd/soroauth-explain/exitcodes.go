package main

import (
	"fmt"
	"strings"
)

// The exit statuses this command can return. A policy engine or CI step
// branches on these numbers, so they are a contract: each one is listed in
// exitCodes, and nothing in this package returns a status that is not.
const (
	exitOK         = 0
	exitError      = 1
	exitUsage      = 2
	exitNotDecoded = 3
)

// exitCode is one row of the exit-status table.
type exitCode struct {
	code    int
	name    string // the constant's identifier, so tests can tie source to table
	meaning string
}

// exitCodes is the one table of exit statuses. The usage text prints it, the
// README carries it verbatim (TestExitCodesReadme), and TestExitCodes
// produces every row from a real command line. Adding a status means adding
// a row here, and the tests then require the README row and a test case for
// it.
var exitCodes = []exitCode{
	{exitOK, "exitOK", "success: the explanation, usage, version or completion script was printed"},
	{exitError, "exitError", "the input could not be read, decoded or explained; stdout is empty"},
	{exitUsage, "exitUsage", "usage error: an unknown flag or command, a stray argument, not exactly one of --entry and --envelope, or a malformed --asset, --rpc or --shell; stdout is empty"},
	{exitNotDecoded, "exitNotDecoded", "--strict was given and the explanation is not decoded; the rendering is still printed"},
}

// exitStatusText renders exitCodes for the usage text.
func exitStatusText() string {
	var b strings.Builder
	b.WriteString("exit status:\n")
	for _, e := range exitCodes {
		fmt.Fprintf(&b, "  %d  %s\n", e.code, e.meaning)
	}
	return b.String()
}

// exitStatusMarkdown renders exitCodes as the README's Markdown table.
func exitStatusMarkdown() string {
	var b strings.Builder
	b.WriteString("| Code | Meaning |\n|---|---|\n")
	for _, e := range exitCodes {
		fmt.Fprintf(&b, "| %d | %s |\n", e.code, e.meaning)
	}
	return b.String()
}

// usage is the full text printed by help and on a usage error: the flags,
// then the exit-status table.
func usage() string {
	return usageText + "\n" + exitStatusText()
}
