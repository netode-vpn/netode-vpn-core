package engine_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestImportGraphGuard enforces §2A.6:
//  1. common/, api/, and engine/ (root) MUST NOT import sing-box, xray-core,
//     engine/singbox, or engine/xray.
//  2. engine/xray/ MUST NOT import any github.com/sagernet/* (GPL) packages.
func TestImportGraphGuard(t *testing.T) {
	netcoreRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("resolve netcore root: %v", err)
	}

	forbiddenInShared := []string{
		"github.com/sagernet/",
		"github.com/xtls/xray-core",
		"netode.local/netcore/engine/singbox",
		"netode.local/netcore/engine/xray",
	}

	for _, dir := range []string{"common", "api"} {
		target := filepath.Join(netcoreRoot, dir)
		if _, err := os.Stat(target); os.IsNotExist(err) {
			continue
		}
		checkDirImports(t, netcoreRoot, target, forbiddenInShared, true)
	}

	// Check root engine/ package files (non-recursive so engine/singbox and engine/xray are checked separately).
	checkDirImports(t, netcoreRoot, filepath.Join(netcoreRoot, "engine"), forbiddenInShared, false)

	// Check engine/xray/ and tun/ never import GPL sagernet packages.
	forbiddenInXray := []string{
		"github.com/sagernet/",
		"netode.local/netcore/engine/singbox",
	}
	for _, dir := range []string{filepath.Join("engine", "xray"), "tun"} {
		target := filepath.Join(netcoreRoot, dir)
		if _, err := os.Stat(target); os.IsNotExist(err) {
			continue
		}
		checkDirImports(t, netcoreRoot, target, forbiddenInXray, true)
	}
}

func checkDirImports(t *testing.T, root, dir string, forbidden []string, recursive bool) {
	t.Helper()
	fset := token.NewFileSet()
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if !recursive && path != dir {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if parseErr != nil {
			t.Errorf("parse %s: %v", path, parseErr)
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		for _, imp := range file.Imports {
			importPath := strings.Trim(imp.Path.Value, `"`)
			for _, bad := range forbidden {
				if importPath == bad || strings.HasPrefix(importPath, bad) {
					t.Errorf("import-graph violation: %s imports forbidden package %q", filepath.ToSlash(rel), importPath)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", dir, err)
	}
}
