package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mustJSON(t *testing.T, v interface{}) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return data
}

// writePackage creates <root>/<dir>/package.json for m.
func writePackage(t *testing.T, root, dir string, m PackageManifest) {
	t.Helper()
	pkgDir := filepath.Join(root, dir)
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", pkgDir, err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "package.json"), mustJSON(t, m), 0o644); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
}

// TestResolveDependenciesRepoDependencyIsUnresolved pins the U-57 fix: a
// dependencies[] entry with repo and no target used to be recorded as a
// resolved edge (so install reported success), although nothing is ever
// fetched. It must now surface as unresolved instead of a silent success.
func TestResolveDependenciesRepoDependencyIsUnresolved(t *testing.T) {
	root := t.TempDir()
	writePackage(t, root, "a", PackageManifest{
		Name:    "a",
		Version: "1.0.0",
		Compat:  Compatibility{ASSCORVer: ">=0.2.0"},
		Deps: []DepEntry{
			{Repo: "https://example.invalid/x.git", Ref: "main"},
		},
	})

	g, err := ResolveDependencies(root)
	if err != nil {
		t.Fatalf("ResolveDependencies: %v", err)
	}
	if len(g.Unresolved) != 1 {
		t.Fatalf("unresolved = %d, want 1 (%+v)", len(g.Unresolved), g.Unresolved)
	}
	u := g.Unresolved[0]
	if u.Dep.Name() != "https://example.invalid/x.git" {
		t.Errorf("unresolved dep name = %q, want the repo URL", u.Dep.Name())
	}
	if !strings.Contains(u.Reason, "external_sources") {
		t.Errorf("reason = %q, want it to point at external_sources", u.Reason)
	}
	if len(g.Edges) != 0 {
		t.Errorf("edges = %d, want 0 (an uninstallable dep must not look resolved)", len(g.Edges))
	}
}

// TestResolveDependenciesLocalDependency keeps the local-package path intact:
// a satisfied dependency still produces exactly one edge and no unresolved
// entry.
func TestResolveDependenciesLocalDependency(t *testing.T) {
	root := t.TempDir()
	writePackage(t, root, "a", PackageManifest{
		Name:    "a",
		Version: "1.0.0",
		Compat:  Compatibility{ASSCORVer: ">=0.2.0"},
		Deps:    []DepEntry{{Package: "b", Version: ">=1.0.0"}},
	})
	writePackage(t, root, "b", PackageManifest{
		Name:    "b",
		Version: "1.2.0",
		Compat:  Compatibility{ASSCORVer: ">=0.2.0"},
	})

	g, err := ResolveDependencies(root)
	if err != nil {
		t.Fatalf("ResolveDependencies: %v", err)
	}
	if len(g.Unresolved) != 0 {
		t.Fatalf("unresolved = %d, want 0 (%+v)", len(g.Unresolved), g.Unresolved)
	}
	if len(g.Edges) != 1 || g.Edges[0].From != "a" || g.Edges[0].To != "b" {
		t.Fatalf("edges = %+v, want a single a→b edge", g.Edges)
	}
}
