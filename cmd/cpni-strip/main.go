package main

import (
	"os"

	"github.com/deeproot/cpni-strip/internal/cli"
)

// Set via -ldflags at build time.
var (
	version = "0.1.0-dev"
	commit  = "none"
)

func main() {
	code := cli.Execute(os.Args[1:], cli.VersionInfo{
		Version: version,
		Commit:  commit,
	}, os.Stdout, os.Stderr)
	os.Exit(code)
}
