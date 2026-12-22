package main

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestTandem_DockerfileSetsAVersionVariableThatThePackageDeclares(t *testing.T) {
	dockerfile, err := os.ReadFile("Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	flags := regexp.MustCompile(`-X main\.(\w+)=`).FindAllSubmatch(dockerfile, -1)
	if len(flags) == 0 {
		t.Fatal("Dockerfile sets no variable of package main with -X")
	}

	declared := packageLevelStringVars(t)
	for _, flag := range flags {
		if name := string(flag[1]); !declared[name] {
			t.Errorf("Dockerfile sets main.%s, but the package declares no string var %s; the linker ignores the flag", name, name)
		}
	}
}

func packageLevelStringVars(t *testing.T) map[string]bool {
	t.Helper()
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range packageLevelVarSpecs(file) {
			addStringVars(names, spec)
		}
	}
	return names
}

func packageLevelVarSpecs(file *ast.File) []*ast.ValueSpec {
	var specs []*ast.ValueSpec
	for _, decl := range file.Decls {
		group, ok := decl.(*ast.GenDecl)
		if !ok || group.Tok != token.VAR {
			continue
		}
		for _, spec := range group.Specs {
			specs = append(specs, spec.(*ast.ValueSpec))
		}
	}
	return specs
}

func addStringVars(names map[string]bool, spec *ast.ValueSpec) {
	for i, value := range spec.Values {
		if literal, ok := value.(*ast.BasicLit); ok && literal.Kind == token.STRING {
			names[spec.Names[i].Name] = true
		}
	}
}

func TestTandem_MagicPacketIsSixFFBytesThenTheMACSixteenTimes(t *testing.T) {
	mac := net.HardwareAddr{0x01, 0x23, 0x45, 0x67, 0x89, 0xab}

	packet := NewUDPWOLSender(noopLogger{}).createMagicPacket(mac)

	if len(packet) != 102 {
		t.Fatalf("packet length = %d, want 102", len(packet))
	}
	if header := packet[:6]; !bytes.Equal(header, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}) {
		t.Errorf("packet starts with % x, want 6 bytes of ff", header)
	}
	for i := 0; i < 16; i++ {
		start := 6 + i*6
		if got := packet[start : start+6]; !bytes.Equal(got, mac) {
			t.Errorf("repetition %d = % x, want % x", i+1, got, []byte(mac))
		}
	}
}
