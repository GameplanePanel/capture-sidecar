package nodecapture

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testPodUID = "11111111-2222-3333-4444-555555555555"

var testContainer = strings.Repeat("a", 64)

// statLine builds a /proc/<pid>/stat body with the given start time (field 22).
func statLine(pid, name string, start uint64) string {
	return fmt.Sprintf("%s (%s) S 1 1 1 0 -1 4194560 100 0 0 0 1 1 0 0 20 0 1 0 %d 1000 100 18446744073709551615\n",
		pid, name, start)
}

// fakeProcess adds one process of the test container to a fake proc directory.
// An empty stat leaves the process without a stat file.
func fakeProcess(t *testing.T, dir, pid, stat string, withNamespace bool) {
	t.Helper()
	proc := filepath.Join(dir, pid)
	if err := os.MkdirAll(filepath.Join(proc, "ns"), 0o700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"cgroup": "0::/kubepods/burstable/pod" + testPodUID + "/" + testContainer + "\n",
	}
	if stat != "" {
		files["stat"] = stat
	}
	if withNamespace {
		files["ns/net"] = ""
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(proc, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func testTargetConfig() Config {
	return Config{PodUID: testPodUID, ContainerID: "containerd://" + testContainer}
}

func TestFindTargetPinsOldestProcess(t *testing.T) {
	type process struct {
		pid, stat     string
		withNamespace bool
	}
	tests := []struct {
		name      string
		processes []process
		want      string
	}{
		{"exec child with a lower PID started later", []process{
			{"900", statLine("900", "sh", 5000), true},
			{"2000", statLine("2000", "java", 100), true},
		}, "2000"},
		{"text order of PIDs", []process{
			{"10234", statLine("10234", "sh", 5000), true},
			{"2000", statLine("2000", "java", 100), true},
		}, "2000"},
		{"equal start times", []process{
			{"10234", statLine("10234", "b", 100), true},
			{"2000", statLine("2000", "a", 100), true},
		}, "2000"},
		{"missing or broken stat goes last", []process{
			{"900", "", true},
			{"901", "901 (sh) S 1", true},
			{"2000", statLine("2000", "java", 5000), true},
		}, "2000"},
		{"no readable stat", []process{
			{"10234", "", true},
			{"2000", "", true},
		}, "2000"},
		{"unpinnable best candidate", []process{
			{"900", statLine("900", "java", 100), false},
			{"901", statLine("901", "sh", 200), true},
		}, "901"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, p := range tt.processes {
				fakeProcess(t, dir, p.pid, p.stat, p.withNamespace)
			}
			target, err := findTargetIn(dir, testTargetConfig())
			if err != nil {
				t.Fatalf("findTargetIn: %v", err)
			}
			t.Cleanup(target.close)
			if target.pid != tt.want {
				t.Fatalf("pinned PID = %s, want %s", target.pid, tt.want)
			}
		})
	}
}

func assertFindTargetError(t *testing.T, dir, want string) {
	t.Helper()
	target, err := findTargetIn(dir, testTargetConfig())
	if err == nil {
		t.Cleanup(target.close)
		t.Fatalf("findTargetIn succeeded, want error containing %q", want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("error = %v, want %q", err, want)
	}
}

func TestFindTargetNotFound(t *testing.T) {
	assertFindTargetError(t, t.TempDir(), "not found")
}

func TestFindTargetNonePinnable(t *testing.T) {
	dir := t.TempDir()
	fakeProcess(t, dir, "900", statLine("900", "java", 100), false)
	fakeProcess(t, dir, "901", statLine("901", "sh", 200), false)
	assertFindTargetError(t, dir, "pin containerd target process")
}

func TestProcessStartTime(t *testing.T) {
	tests := []struct {
		name, stat string
		want       uint64
		ok         bool
	}{
		{"plain name", statLine("7", "java", 12345), 12345, true},
		{"spaces and parentheses", statLine("7", "(a) b) c", 67890), 67890, true},
		{"truncated", "7 (java) S 1 1 1 0 -1", 0, false},
		{"no parenthesis", "7 java S 1", 0, false},
		{"not a number", "7 (java) S" + strings.Repeat(" x", 19), 0, false},
		{"empty", "", 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := processStartTime(tt.stat)
			if got != tt.want || ok != tt.ok {
				t.Fatalf("processStartTime(%q) = %d, %v, want %d, %v", tt.stat, got, ok, tt.want, tt.ok)
			}
		})
	}
}
