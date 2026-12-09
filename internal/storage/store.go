package storage

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// ErrEvidenceWORM is returned on any attempt to mutate or delete an existing evidence record.
var ErrEvidenceWORM = errors.New("evidence_log is append-only WORM: UPDATE and DELETE are forbidden")

// Backend defines the storage contract for G1 Heartbeat.
// v1 ships with a single-node, single-writer zero-dependency Store (WAL-first signed NDJSON
// evidence log + rebuildable state snapshot). Keeping storage behind this interface preserves
// a clean seam for future multi-node backends without implying HA in v1.
type Backend interface {
	Close() error
	Ping(ctx context.Context) error
	Dir() string
	Read(fn func(st *StateSnapshot) error) error
	Write(fn func(st *StateSnapshot) error) error
	AppendEvidence(build func(seq int64, prevRaw json.RawMessage) (json.RawMessage, error)) error
	ReadEvidence() []json.RawMessage
	UpdateEvidence(seq int64, raw json.RawMessage) error
	DeleteEvidence(seq int64) error
	NeedsReplay() bool
	MarkReplayed() error
	ResetAll(preserveOperators bool) error
}

// StateSnapshot holds control-plane tables serialized atomically to state.json.
// The signed NDJSON evidence log (evidence.ndjson) is the write-ahead source of truth;
// state.json is a snapshot that is rebuilt by replay if missing or corrupt after a crash.
type StateSnapshot struct {
	Agents               map[string]json.RawMessage `json:"agents"`
	StandingClasses      map[string]json.RawMessage `json:"standing_classes"`
	Delegations          map[string]json.RawMessage `json:"delegations"`
	ConnectorConfigs     map[string]json.RawMessage `json:"connector_configs"`
	Heartbeats           map[string]json.RawMessage `json:"heartbeats"` // key: human_id + "\x00" + source_id
	Grants               map[string]json.RawMessage `json:"grants"`
	EvidenceDestinations map[string]json.RawMessage `json:"evidence_destinations"`
	Operators            map[string]json.RawMessage `json:"operators"`
	RosterSchedules      map[string]json.RawMessage `json:"roster_schedules"` // key: source_id + "\x00" + schedule_id
	RosterStates         map[string]json.RawMessage `json:"roster_states"`    // key: source_id + "\x00" + schedule_id + "\x00" + position
	EnforceLiveSession   bool                       `json:"enforce_live_session"` // false (default) = company good standing; true = enforce live active session ("on the wire")
}

// Store is the v1 single-node, single-writer, zero-dependency pure-Go embedded store.
type Store struct {
	mu           sync.RWMutex
	dir          string // ":memory:" means in-memory only
	statePath    string
	evidencePath string
	state        StateSnapshot
	evidence     []json.RawMessage
	needsReplay  bool
}

var _ Backend = (*Store)(nil)

// Open opens (or initializes) a pure-Go embedded store at path.
// If evidence.ndjson exists on disk but state.json is missing or corrupt (simulated crash),
// NeedsReplay() returns true so the caller can rebuild state deterministically from the WAL.
func Open(path string) (*Store, error) {
	s := &Store{
		state: newEmptySnapshot(),
	}
	if path == "" || path == ":memory:" {
		s.dir = ":memory:"
		return s, nil
	}
	dir := path
	if filepath.Ext(path) != "" {
		dir = filepath.Dir(path)
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("create storage directory: %w", err)
	}
	s.dir = dir
	s.statePath = filepath.Join(dir, "state.json")
	s.evidencePath = filepath.Join(dir, "evidence.ndjson")

	// 1. Load write-ahead signed evidence log (source of truth) first.
	if f, err := os.Open(s.evidencePath); err == nil {
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		for scanner.Scan() {
			line := append([]byte(nil), scanner.Bytes()...)
			if len(line) > 0 {
				s.evidence = append(s.evidence, json.RawMessage(line))
			}
		}
		_ = f.Close()
		if err := scanner.Err(); err != nil {
			return nil, fmt.Errorf("load evidence.ndjson: %w", err)
		}
	}

	// 2. Load snapshot if present & valid; otherwise flag NeedsReplay when WAL has records.
	data, err := os.ReadFile(s.statePath)
	if err == nil && len(data) > 0 {
		if uErr := json.Unmarshal(data, &s.state); uErr != nil {
			// Corrupt snapshot after crash: rebuild from signed NDJSON WAL.
			s.state = newEmptySnapshot()
			if len(s.evidence) > 0 {
				s.needsReplay = true
			}
		} else {
			ensureMaps(&s.state)
		}
	} else if len(s.evidence) > 0 {
		// Missing snapshot after crash: rebuild from signed NDJSON WAL.
		s.needsReplay = true
	}

	return s, nil
}

func newEmptySnapshot() StateSnapshot {
	return StateSnapshot{
		Agents:               map[string]json.RawMessage{},
		StandingClasses:      map[string]json.RawMessage{},
		Delegations:          map[string]json.RawMessage{},
		ConnectorConfigs:     map[string]json.RawMessage{},
		Heartbeats:           map[string]json.RawMessage{},
		Grants:               map[string]json.RawMessage{},
		EvidenceDestinations: map[string]json.RawMessage{},
		Operators:            map[string]json.RawMessage{},
		RosterSchedules:      map[string]json.RawMessage{},
		RosterStates:         map[string]json.RawMessage{},
	}
}

func ensureMaps(st *StateSnapshot) {
	if st.Agents == nil {
		st.Agents = map[string]json.RawMessage{}
	}
	if st.StandingClasses == nil {
		st.StandingClasses = map[string]json.RawMessage{}
	}
	if st.Delegations == nil {
		st.Delegations = map[string]json.RawMessage{}
	}
	if st.ConnectorConfigs == nil {
		st.ConnectorConfigs = map[string]json.RawMessage{}
	}
	if st.Heartbeats == nil {
		st.Heartbeats = map[string]json.RawMessage{}
	}
	if st.Grants == nil {
		st.Grants = map[string]json.RawMessage{}
	}
	if st.EvidenceDestinations == nil {
		st.EvidenceDestinations = map[string]json.RawMessage{}
	}
	if st.Operators == nil {
		st.Operators = map[string]json.RawMessage{}
	}
	if st.RosterSchedules == nil {
		st.RosterSchedules = map[string]json.RawMessage{}
	}
	if st.RosterStates == nil {
		st.RosterStates = map[string]json.RawMessage{}
	}
}

func (s *Store) Close() error              { return nil }
func (s *Store) Ping(context.Context) error { return nil }
func (s *Store) Dir() string               { return s.dir }
func (s *Store) NeedsReplay() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.needsReplay
}

// MarkReplayed persists the freshly rebuilt snapshot and clears needsReplay.
func (s *Store) MarkReplayed() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.needsReplay = false
	return s.persistStateLocked()
}

func (s *Store) Read(fn func(st *StateSnapshot) error) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return fn(&s.state)
}

func (s *Store) Write(fn func(st *StateSnapshot) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := fn(&s.state); err != nil {
		return err
	}
	return s.persistStateLocked()
}

// AppendEvidence writes and fsyncs a signed record to evidence.ndjson (write-ahead).
func (s *Store) AppendEvidence(build func(seq int64, prevRaw json.RawMessage) (json.RawMessage, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	var prev json.RawMessage
	if n := len(s.evidence); n > 0 {
		prev = s.evidence[n-1]
	}
	seq := int64(len(s.evidence) + 1)
	raw, err := build(seq, prev)
	if err != nil {
		return err
	}
	if s.evidencePath != "" {
		f, err := os.OpenFile(s.evidencePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return fmt.Errorf("open evidence.ndjson: %w", err)
		}
		if _, err := f.Write(append(raw, '\n')); err != nil {
			_ = f.Close()
			return fmt.Errorf("append evidence.ndjson: %w", err)
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return fmt.Errorf("sync evidence.ndjson: %w", err)
		}
		_ = f.Close()
	}
	s.evidence = append(s.evidence, append(json.RawMessage(nil), raw...))
	return nil
}

func (s *Store) ReadEvidence() []json.RawMessage {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]json.RawMessage, len(s.evidence))
	copy(out, s.evidence)
	return out
}

func (s *Store) UpdateEvidence(int64, json.RawMessage) error { return ErrEvidenceWORM }
func (s *Store) DeleteEvidence(int64) error                  { return ErrEvidenceWORM }

// ResetAll resets all control-plane tables, sink counters, and the evidence log to a clean
// genesis state (used exclusively by the Demo Reset action). Operator accounts are preserved
// when preserveOperators is true so active console sessions remain authenticated.
func (s *Store) ResetAll(preserveOperators bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	ops := map[string]json.RawMessage{}
	if preserveOperators {
		for k, v := range s.state.Operators {
			ops[k] = v
		}
	}
	s.state = newEmptySnapshot()
	s.state.Operators = ops
	s.evidence = nil
	s.needsReplay = false

	if s.evidencePath != "" {
		if err := os.WriteFile(s.evidencePath, nil, 0o600); err != nil {
			return fmt.Errorf("truncate evidence.ndjson: %w", err)
		}
	}
	return s.persistStateLocked()
}

func (s *Store) persistStateLocked() error {
	if s.statePath == "" {
		return nil
	}
	data, err := json.MarshalIndent(&s.state, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.statePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.statePath)
}

// PutJSON marshals v into the target map under key.
func PutJSON(m map[string]json.RawMessage, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	m[key] = json.RawMessage(b)
	return nil
}

// GetJSON unmarshals m[key] into out. Returns os.ErrNotExist if absent.
func GetJSON(m map[string]json.RawMessage, key string, out any) error {
	raw, ok := m[key]
	if !ok {
		return os.ErrNotExist
	}
	return json.Unmarshal(raw, out)
}
