package handoff

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// NDJSONSink writes generic sanitized NDJSON events to an optional stream and/or rotated local file.
// File writes are decoupled from any external log collector so collector outages never affect handoff.
type NDJSONSink struct {
	mu       sync.Mutex
	stream   io.Writer
	filePath string
	maxBytes int64
}

// NewNDJSONSink creates a sanitized NDJSON event sink. Either stream or filePath may be empty.
func NewNDJSONSink(stream io.Writer, filePath string, maxBytes int64) *NDJSONSink {
	if maxBytes <= 0 {
		maxBytes = 128 * 1024
	}
	return &NDJSONSink{
		stream:   stream,
		filePath: filePath,
		maxBytes: maxBytes,
	}
}

// Emit serializes ev as a single NDJSON line to the configured outputs.
func (s *NDJSONSink) Emit(ev Event) error {
	if ev.Schema == 0 {
		ev.Schema = EventSchemaVersion
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("marshal handoff event: %w", err)
	}
	line = append(line, '\n')

	s.mu.Lock()
	defer s.mu.Unlock()

	var firstErr error
	if s.stream != nil {
		if _, err := s.stream.Write(line); err != nil {
			firstErr = err
		}
	}
	if s.filePath != "" {
		if err := s.appendFileLocked(line); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (s *NDJSONSink) appendFileLocked(line []byte) error {
	if err := os.MkdirAll(filepath.Dir(s.filePath), 0700); err != nil {
		return err
	}
	if info, err := os.Stat(s.filePath); err == nil && info.Size()+int64(len(line)) > s.maxBytes {
		_ = os.Rename(s.filePath, s.filePath+".1")
	}
	f, err := os.OpenFile(s.filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(line)
	return err
}
