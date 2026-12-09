//go:build engine && !oscal

package main

import (
	"fmt"
	"os"
)

// runExport keeps `asscor export` a recognized subcommand in builds without the
// oscal tag, and says exactly which tag is missing instead of falling through
// to a full assessment run.
func runExport(args []string) int {
	fmt.Fprintln(os.Stderr, "asscor export oscal: 本二进制未启用 oscal 构建标签；用 -tags \"engine,oscal\" 重新构建")
	return 2
}
