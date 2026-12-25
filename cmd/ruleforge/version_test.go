package main

import (
	"os"
	"regexp"
	"testing"
)

// Docker images and plain "go build" binaries report the version constant as it
// stands in the source, so it has to move with every release.
func TestVersionMatchesChangelog(t *testing.T) {
	b, err := os.ReadFile("../../CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^## (\d+\.\d+\.\d+)\b`).FindSubmatch(b)
	if m == nil {
		t.Fatal("no released version heading in CHANGELOG.md")
	}
	if got := string(m[1]); got != version {
		t.Fatalf("version is %q, newest CHANGELOG release is %q", version, got)
	}
}
