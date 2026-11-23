package architecture

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func checkFile(path string, source []byte) []string {
	file, err := parser.ParseFile(token.NewFileSet(), path, source, 0)
	if err != nil {
		return []string{path + ": " + err.Error()}
	}
	var violations []string
	for _, imp := range file.Imports {
		name, _ := strconv.Unquote(imp.Path.Value)
		if strings.HasPrefix(path, "cmd/") {
			allowed := map[string]bool{
				"context": true, "errors": true, "fmt": true, "net/http": true, "os": true,
				"os/signal": true, "syscall": true, "time": true,
				"nms.local/simulator/internal/journal": true,
				"nms.local/simulator/internal/signals": true,
				"nms.local/simulator/internal/simhttp": true,
			}
			if !allowed[name] {
				violations = append(violations, path+": cmd may only compose dependencies and manage lifecycle, unexpected import "+name)
			}
		}
		if strings.HasPrefix(path, "internal/cpe/") || strings.HasPrefix(path, "internal/journal/") {
			if strings.HasPrefix(name, "net/") || strings.Contains(name, "/simhttp") || strings.Contains(name, "/cmd/") {
				violations = append(violations, path+": model and journal must not depend on transport "+name)
			}
		}
	}
	if strings.HasPrefix(path, "cmd/") {
		for _, declaration := range file.Decls {
			if function, ok := declaration.(*ast.FuncDecl); ok && function.Name.Name != "main" && function.Name.Name != "run" {
				violations = append(violations, path+": move application function "+function.Name.Name+" to its owning internal package")
			}
		}
	}
	return violations
}

func TestDependencyBoundaries(t *testing.T) {
	_, filename, _, _ := runtime.Caller(0)
	root := filepath.Clean(filepath.Join(filepath.Dir(filename), "../.."))
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		source, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		for _, violation := range checkFile(filepath.ToSlash(relative), source) {
			t.Error(violation)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestBoundaryCheckerRejectsViolations(t *testing.T) {
	for _, fixture := range []struct{ path, source, rule string }{
		{"cmd/simulator/main.go", "package main; import \"crypto/sha256\"", "unexpected import"},
		{"cmd/simulator/main.go", "package main; func applyCommand() {}", "move application function"},
		{"internal/cpe/behavior.go", "package cpe; import \"net/http\"", "must not depend on transport"},
		{"internal/journal/store.go", "package journal; import \"nms.local/simulator/internal/simhttp\"", "must not depend on transport"},
	} {
		result := strings.Join(checkFile(fixture.path, []byte(fixture.source)), "\n")
		if !strings.Contains(result, fixture.path) || !strings.Contains(result, fixture.rule) {
			t.Errorf("fixture %s failed to identify %s: %s", fixture.path, fixture.rule, result)
		}
	}
}
