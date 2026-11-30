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
				"context": true, "errors": true, "fmt": true, "io": true, "net/http": true, "os": true,
				"os/signal": true, "syscall": true, "time": true,
				"nms.local/simulator/internal/journal": true,
				"nms.local/simulator/internal/cpe":     true,
				"nms.local/simulator/internal/signals": true,
				"nms.local/simulator/internal/simhttp": true,
			}
			if !allowed[name] {
				violations = append(violations, path+": cmd may only compose dependencies and manage lifecycle, unexpected import "+name)
			}
		}
		if strings.HasPrefix(path, "internal/cpe/") && (name == "encoding/json" || name == "os" || name == "flag") {
			violations = append(violations, path+": model must not decode wire payloads or own process configuration "+name)
		}
		if (strings.HasPrefix(path, "internal/signals/") || strings.HasPrefix(path, "internal/simhttp/")) && name == "os" {
			violations = append(violations, path+": process environment must be supplied by cmd")
		}

		internalAllowed := map[string]map[string]bool{
			"cpe":      {},
			"journal":  {"nms.local/simulator/internal/cpe": true, "nms.local/simulator/internal/protocol": true},
			"simhttp":  {"nms.local/simulator/internal/cpe": true, "nms.local/simulator/internal/journal": true, "nms.local/simulator/internal/protocol": true},
			"signals":  {},
			"protocol": {"nms.local/simulator/internal/cpe": true},
		}
		parts := strings.Split(path, "/")
		if len(parts) > 2 && parts[0] == "internal" && strings.HasPrefix(name, "nms.local/simulator/") {
			if !internalAllowed[parts[1]][name] {
				violations = append(violations, path+": forbidden application dependency "+name)
			}
		}
		if strings.HasPrefix(path, "internal/cpe/") || strings.HasPrefix(path, "internal/journal/") || strings.HasPrefix(path, "internal/protocol/") {
			if name == "net" || (strings.HasPrefix(name, "net/") && name != "net/netip") || strings.Contains(name, "/simhttp") || strings.Contains(name, "/cmd/") {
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
		{"internal/cpe/behavior.go", "package cpe; import \"nms.local/simulator/internal/signals\"", "forbidden application dependency"},
		{"internal/journal/store.go", "package journal; import \"nms.local/simulator/internal/signals\"", "forbidden application dependency"},
		{"internal/signals/heartbeat.go", "package signals; import \"nms.local/simulator/internal/journal\"", "forbidden application dependency"},
		{"internal/cpe/behavior.go", "package cpe; import \"encoding/json\"", "model must not decode wire"},
		{"internal/signals/heartbeat.go", "package signals; import \"os\"", "environment must be supplied"},
		{"internal/cpe/behavior.go", "package cpe; import \"net\"", "must not depend on transport"},
		{"internal/protocol/command.go", "package protocol; import \"net/http\"", "must not depend on transport"},
	} {
		result := strings.Join(checkFile(fixture.path, []byte(fixture.source)), "\n")
		if !strings.Contains(result, fixture.path) || !strings.Contains(result, fixture.rule) {
			t.Errorf("fixture %s failed to identify %s: %s", fixture.path, fixture.rule, result)
		}
	}
}
