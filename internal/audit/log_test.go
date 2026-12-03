// SPDX-License-Identifier: Apache-2.0
package audit

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHashChainAndTamperDetection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	if _, err := l.Append("incident.created", map[string]any{"id": "inc_1", "action": "freeze"}); err != nil {
		t.Fatalf("Append 1: %v", err)
	}
	if _, err := l.Append("incident.triaged", map[string]any{"id": "inc_1", "risk": 95}); err != nil {
		t.Fatalf("Append 2: %v", err)
	}

	// Re-open to verify chain continuation across daemon restarts.
	l2, err := Open(path)
	if err != nil {
		t.Fatalf("Re-Open: %v", err)
	}
	if _, err := l2.Append("incident.operator_action", map[string]any{"id": "inc_1", "status": "killed"}); err != nil {
		t.Fatalf("Append 3: %v", err)
	}

	n, err := Verify(path)
	if err != nil || n != 3 {
		t.Fatalf("expected 3 valid entries, got n=%d err=%v", n, err)
	}

	// Tamper with a single character in entry 2.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	tampered := strings.Replace(string(raw), `"risk":95`, `"risk":10`, 1)
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	if _, err := Verify(path); err == nil {
		t.Fatalf("expected Verify to detect tampered entry")
	}
}

func TestLargeEntryDoesNotBreakOpenOrVerify(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	big := strings.Repeat("A", 6*1024*1024)
	if _, err := l.Append("incident.created", map[string]any{"cmdline": big}); err != nil {
		t.Fatalf("Append big: %v", err)
	}
	if n, err := Verify(path); err != nil || n != 1 {
		t.Fatalf("Verify with >5 MiB entry: n=%d err=%v", n, err)
	}
	l2, err := Open(path)
	if err != nil {
		t.Fatalf("Open with >5 MiB entry: %v", err)
	}
	if _, err := l2.Append("next", map[string]any{}); err != nil {
		t.Fatalf("Append after big entry: %v", err)
	}
	if n, err := Verify(path); err != nil || n != 2 {
		t.Fatalf("Verify: n=%d err=%v", n, err)
	}
}

func TestTornTrailingLineIsQuarantinedAndChainRecovers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := l.Append("incident.created", map[string]any{"id": "inc_1"}); err != nil {
		t.Fatalf("Append: %v", err)
	}
	torn := `{"seq":2,"ha`
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(torn); err != nil {
		t.Fatal(err)
	}
	f.Close()

	l2, err := Open(path)
	if err != nil {
		t.Fatalf("Open must recover from torn tail: %v", err)
	}
	quarantined, err := os.ReadFile(path + ".torn")
	if err != nil || string(quarantined) != torn {
		t.Fatalf("expected torn bytes quarantined, got %q err=%v", quarantined, err)
	}
	if _, err := l2.Append("incident.after", map[string]any{"id": "inc_2"}); err != nil {
		t.Fatalf("Append after recovery: %v", err)
	}
	n, err := Verify(path)
	if err != nil || n != 3 {
		t.Fatalf("Verify after recovery: n=%d err=%v", n, err)
	}
	raw, _ := os.ReadFile(path)
	lines := bytes.Split(bytes.TrimSpace(raw), []byte("\n"))
	var rec Entry
	if err := json.Unmarshal(lines[1], &rec); err != nil || rec.Kind != "audit.recovered_torn_tail" {
		t.Fatalf("expected audit.recovered_torn_tail as entry 2, got %+v err=%v", rec, err)
	}
}

func TestFailedAppendRollsBackPartialWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append("a", map[string]any{}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(path)
	l.writeHook = func(f *os.File, b []byte) (int, error) {
		n, _ := f.Write(b[:len(b)/2])
		return n, os.ErrDeadlineExceeded
	}
	if _, err := l.Append("b", map[string]any{}); err == nil {
		t.Fatalf("expected write failure")
	}
	after, _ := os.Stat(path)
	if after.Size() != before.Size() {
		t.Fatalf("file not rolled back: %d -> %d", before.Size(), after.Size())
	}
	l.writeHook = nil
	if _, err := l.Append("c", map[string]any{}); err != nil {
		t.Fatal(err)
	}
	if n, err := Verify(path); err != nil || n != 2 {
		t.Fatalf("Verify: n=%d err=%v", n, err)
	}
}
