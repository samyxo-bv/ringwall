// SPDX-License-Identifier: Apache-2.0
package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const genesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

type Entry struct {
	Seq       uint64          `json:"seq"`
	Timestamp time.Time       `json:"timestamp"`
	Kind      string          `json:"kind"`
	PrevHash  string          `json:"prev_hash"`
	Hash      string          `json:"hash"`
	Payload   json.RawMessage `json:"payload"`
}

// Log writes a tamper-evident SHA-256 hash-chained JSONL audit log (mode 0600, root-only).
type Log struct {
	mu       sync.Mutex
	path     string
	seq      uint64
	lastHash string

	// writeHook lets tests inject partial-write failures. Nil in production.
	writeHook func(f *os.File, b []byte) (int, error)
}

func Open(path string) (*Log, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create audit log dir: %w", err)
	}
	l := &Log{
		path:     path,
		lastHash: genesisHash,
	}
	if _, err := os.Stat(path); err == nil {
		torn, err := recoverTornTail(path)
		if err != nil {
			return nil, fmt.Errorf("recover audit log tail: %w", err)
		}
		seq, lastHash, err := readChainTail(path)
		if err != nil {
			return nil, fmt.Errorf("read existing audit log tail: %w", err)
		}
		l.seq = seq
		l.lastHash = lastHash
		if torn != nil {
			if _, err := l.Append("audit.recovered_torn_tail", torn); err != nil {
				return nil, fmt.Errorf("record torn tail recovery: %w", err)
			}
		}
	}
	return l, nil
}

// tornTailInfo describes bytes quarantined from an incomplete trailing line.
type tornTailInfo struct {
	QuarantineFile string `json:"quarantine_file"`
	Bytes          int    `json:"bytes"`
	SHA256         string `json:"sha256"`
}

// recoverTornTail handles a trailing line without '\n' (crash, power loss, ENOSPC). A tail that is a
// complete entry only missing its newline is completed; anything else is moved to <path>.torn and the
// log is truncated back to the last complete line. It returns nil when nothing needed quarantining.
func recoverTornTail(path string) (*tornTailInfo, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := st.Size()
	if size == 0 {
		return nil, nil
	}
	// Walk back in chunks to find the last newline.
	lastNL := int64(-1)
	buf := make([]byte, 64*1024)
	for end := size; end > 0 && lastNL < 0; {
		start := end - int64(len(buf))
		if start < 0 {
			start = 0
		}
		chunk := buf[:end-start]
		if _, err := f.ReadAt(chunk, start); err != nil {
			return nil, err
		}
		if i := bytes.LastIndexByte(chunk, '\n'); i >= 0 {
			lastNL = start + int64(i)
		}
		end = start
	}
	if lastNL == size-1 {
		return nil, nil
	}
	tail := make([]byte, size-(lastNL+1))
	if _, err := f.ReadAt(tail, lastNL+1); err != nil {
		return nil, err
	}
	var probe Entry
	if json.Unmarshal(bytes.TrimSpace(tail), &probe) == nil && probe.Hash != "" {
		// Complete entry that only lost its newline: finish the line instead of discarding it.
		if _, err := f.WriteAt([]byte{'\n'}, size); err != nil {
			return nil, err
		}
		return nil, f.Sync()
	}

	tornPath := path + ".torn"
	tf, err := os.OpenFile(tornPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open quarantine file: %w", err)
	}
	if _, err := tf.Write(tail); err != nil {
		_ = tf.Close()
		return nil, fmt.Errorf("write quarantine file: %w", err)
	}
	if err := tf.Sync(); err != nil {
		_ = tf.Close()
		return nil, err
	}
	if err := tf.Close(); err != nil {
		return nil, err
	}
	if err := f.Truncate(lastNL + 1); err != nil {
		return nil, fmt.Errorf("truncate torn tail: %w", err)
	}
	if err := f.Sync(); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(tail)
	return &tornTailInfo{QuarantineFile: tornPath, Bytes: len(tail), SHA256: hex.EncodeToString(sum[:])}, nil
}

// forEachLine streams newline-delimited lines of any length (no fixed token cap).
func forEachLine(path string, fn func(line []byte) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 64*1024)
	for {
		line, err := r.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			if ferr := fn(line); ferr != nil {
				return ferr
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (l *Log) Append(kind string, payload any) (Entry, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return Entry{}, fmt.Errorf("marshal audit payload: %w", err)
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	nextSeq := l.seq + 1
	now := time.Now().UTC().Truncate(time.Microsecond)
	e := Entry{
		Seq:       nextSeq,
		Timestamp: now,
		Kind:      kind,
		PrevHash:  l.lastHash,
		Payload:   raw,
	}
	e.Hash = computeHash(e)

	line, err := json.Marshal(e)
	if err != nil {
		return Entry{}, err
	}

	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return Entry{}, fmt.Errorf("open audit log: %w", err)
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return Entry{}, fmt.Errorf("stat audit log: %w", err)
	}
	origSize := st.Size()
	// On any write/sync failure, roll the file back so no torn partial line is left behind.
	rollback := func() { _ = f.Truncate(origSize) }
	data := append(line, '\n')
	write := func(f *os.File, b []byte) (int, error) { return f.Write(b) }
	if l.writeHook != nil {
		write = l.writeHook
	}
	if _, err := write(f, data); err != nil {
		rollback()
		_ = f.Close()
		return Entry{}, fmt.Errorf("write audit log: %w", err)
	}
	if err := f.Sync(); err != nil {
		rollback()
		_ = f.Close()
		return Entry{}, fmt.Errorf("sync audit log: %w", err)
	}
	if err := f.Close(); err != nil {
		return Entry{}, err
	}

	// Only advance sequence & chain tip after durable write + fsync succeeded.
	l.seq = nextSeq
	l.lastHash = e.Hash
	return e, nil
}

func computeHash(e Entry) string {
	h := sha256.New()
	fmt.Fprintf(h, "%d|%s|%s|%s|", e.Seq, e.Timestamp.UTC().Format(time.RFC3339Nano), e.Kind, e.PrevHash)
	h.Write(e.Payload)
	return hex.EncodeToString(h.Sum(nil))
}

func readChainTail(path string) (uint64, string, error) {
	var seq uint64
	last := genesisHash
	err := forEachLine(path, func(line []byte) error {
		var e Entry
		if err := json.Unmarshal(line, &e); err != nil {
			return err
		}
		seq = e.Seq
		last = e.Hash
		return nil
	})
	if err != nil {
		return 0, "", err
	}
	return seq, last, nil
}

// Verify checks every single entry in the hash chain and returns an error on any tampering.
func Verify(path string) (int, error) {
	prev := genesisHash
	var expectedSeq uint64 = 1
	count := 0
	err := forEachLine(path, func(line []byte) error {
		var e Entry
		if err := json.Unmarshal(line, &e); err != nil {
			return fmt.Errorf("line %d invalid json: %w", count+1, err)
		}
		if e.Seq != expectedSeq {
			return fmt.Errorf("sequence mismatch at line %d: got %d want %d", count+1, e.Seq, expectedSeq)
		}
		if e.PrevHash != prev {
			return fmt.Errorf("broken hash chain at seq %d: prev_hash mismatch", e.Seq)
		}
		if e.Hash != computeHash(e) {
			return fmt.Errorf("tampered entry at seq %d: hash mismatch", e.Seq)
		}
		prev = e.Hash
		expectedSeq++
		count++
		return nil
	})
	return count, err
}
