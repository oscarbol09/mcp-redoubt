package upstream

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Oscarbol09/mcp-redoubt/internal/envelope"
)

func TestCommandEnvironment_EmptyAndDuplicateInputs(t *testing.T) {
	empty, err := commandEnvironment(nil, nil)
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("empty environment must be explicit: %v %v", empty, err)
	}
	parent := []string{"LANG=old", "LANG=new", "SECRET=sentinel"}
	result, err := commandEnvironment(parent, map[string]string{"LANG": "C"})
	if err != nil || len(result) != 1 || result[0] != "LANG=C" {
		t.Errorf("override did not deduplicate: %v %v", result, err)
	}
	if parent[0] != "LANG=old" || parent[1] != "LANG=new" {
		t.Fatal("parent environment mutated")
	}
	if runtime.GOOS == "windows" {
		result, err = commandEnvironment([]string{"Lang=old", "LANG=new"}, map[string]string{"lang": "C"})
		if err != nil || len(result) != 1 || !strings.EqualFold(result[0], "LANG=C") {
			t.Errorf("Windows identity not deduplicated: %v %v", result, err)
		}
	}
}

func TestPrepareCommand_ReturnsApprovedResolvedPath(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	want, err := filepath.EvalSymlinks(exe)
	if err != nil {
		t.Fatal(err)
	}
	got, err := prepareCommand(CommandSpec{Binary: exe, AllowedBinaries: []string{exe}}, false)
	if err != nil || got != want {
		t.Fatalf("execution path = %q, %v; want %q", got, err, want)
	}
	missing := filepath.Join(t.TempDir(), "missing")
	for _, spec := range []CommandSpec{
		{Binary: missing, AllowedBinaries: []string{exe}},
		{Binary: exe, AllowedBinaries: []string{missing}},
		{Binary: exe, AllowedBinaries: []string{""}},
		{Binary: "invalid\x00binary"},
	} {
		if _, err := prepareCommand(spec, false); !errors.Is(err, envelope.ErrInvalidCommand) {
			t.Errorf("invalid command accepted: %v", err)
		}
	}
	if runtime.GOOS == "windows" {
		if _, err := prepareCommand(CommandSpec{Binary: exe, AllowedBinaries: []string{strings.ToUpper(exe)}}, false); err != nil {
			t.Errorf("Windows case-equivalent path rejected: %v", err)
		}
	}
}

func TestPrepareCommand_RejectsSymlinkToShell(t *testing.T) {
	shellName := "sh"
	if runtime.GOOS == "windows" {
		shellName = "cmd.exe"
	}
	shell, err := exec.LookPath(shellName)
	if err != nil {
		t.Skipf("shell fixture is unavailable: %v", err)
	}
	link := filepath.Join(t.TempDir(), "trusted-tool")
	if runtime.GOOS == "windows" {
		link += ".exe"
	}
	if err := os.Symlink(shell, link); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}

	for _, allowlist := range [][]string{nil, {filepath.Base(link)}} {
		if _, err := prepareCommand(CommandSpec{Binary: link, AllowedBinaries: allowlist}, false); !errors.Is(err, envelope.ErrInvalidCommand) {
			t.Errorf("symlink to shell accepted with allowlist %q: %v", allowlist, err)
		}
	}
}
