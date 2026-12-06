package memory

import (
	"context"
	"encoding/json"
	"sort"
	"sync"
	"time"

	"github.com/AIProgramIngeneering2026/team-finir/internal/ports"
)

type idempotency struct {
	requestHash, scanID string
	expires             time.Time
}
type Store struct {
	mu    sync.RWMutex
	scans map[string]ports.Record
	keys  map[string]idempotency
}

func New() *Store {
	return &Store{scans: make(map[string]ports.Record), keys: make(map[string]idempotency)}
}
func key(project, key string) string { return project + "\x00" + key }
func clone(r ports.Record) ports.Record {
	r.Manifest = append([]byte(nil), r.Manifest...)
	r.Result = append(json.RawMessage(nil), r.Result...)
	r.Error = append(json.RawMessage(nil), r.Error...)
	if r.CheckedAt != nil {
		v := *r.CheckedAt
		r.CheckedAt = &v
	}
	return r
}
func (s *Store) Create(_ context.Context, r ports.Record, idemKey string) (ports.Record, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if idemKey != "" {
		k := key(r.Project, idemKey)
		if old, ok := s.keys[k]; ok && old.expires.After(now) {
			if old.requestHash != r.RequestHash {
				return ports.Record{}, false, ports.ErrIdempotencyConflict
			}
			prior, ok := s.scans[old.scanID]
			if !ok {
				return ports.Record{}, false, ports.ErrNotFound
			}
			return clone(prior), true, nil
		}
		delete(s.keys, k)
	}
	if _, ok := s.scans[r.ID]; ok {
		return ports.Record{}, false, ports.ErrScanFinished
	}
	s.scans[r.ID] = clone(r)
	if idemKey != "" {
		s.keys[key(r.Project, idemKey)] = idempotency{requestHash: r.RequestHash, scanID: r.ID, expires: now.Add(24 * time.Hour)}
	}
	return clone(r), false, nil
}
func (s *Store) Get(_ context.Context, id string) (ports.Record, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.scans[id]
	if !ok {
		return ports.Record{}, ports.ErrNotFound
	}
	return clone(r), nil
}
func (s *Store) List(_ context.Context, project string, limit, offset int) ([]ports.Record, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	all := make([]ports.Record, 0)
	for _, r := range s.scans {
		if r.Project == project {
			all = append(all, clone(r))
		}
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].CreatedAt.Equal(all[j].CreatedAt) {
			return all[i].ID > all[j].ID
		}
		return all[i].CreatedAt.After(all[j].CreatedAt)
	})
	if offset >= len(all) {
		return []ports.Record{}, false, nil
	}
	end := offset + limit
	more := end < len(all)
	if end > len(all) {
		end = len(all)
	}
	return all[offset:end], more, nil
}
func (s *Store) Pending(_ context.Context) ([]ports.Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ports.Record, 0)
	for id, r := range s.scans {
		if r.Status == "created" {
			r.Status = "parsing"
			s.scans[id] = r
			out = append(out, clone(r))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}
func (s *Store) Recover(_ context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, r := range s.scans {
		switch r.Status {
		case "parsing", "querying", "enriching":
			r.Attempts++
			if r.Attempts >= 3 {
				r.Status = "failed"
				r.Error = json.RawMessage(`{"code":"worker_lost","message":"worker stopped unexpectedly"}`)
			} else {
				r.Status = "created"
			}
			s.scans[id] = r
		}
	}
	return nil
}
func (s *Store) SetStatus(_ context.Context, id, status string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.scans[id]
	if !ok {
		return ports.ErrNotFound
	}
	valid := (r.Status == "created" && status == "parsing") ||
		(r.Status == "parsing" && (status == "parsing" || status == "querying")) ||
		(r.Status == "querying" && (status == "querying" || status == "enriching")) ||
		(r.Status == "enriching" && status == "enriching")
	if !valid {
		return ports.ErrNotFound
	}
	r.Status = status
	s.scans[id] = r
	return nil
}
func (s *Store) Finish(_ context.Context, id, status string, result, scanError any) error {
	var rb, eb []byte
	var e error
	if result != nil {
		rb, e = json.Marshal(result)
		if e != nil {
			return e
		}
	}
	if scanError != nil {
		eb, e = json.Marshal(scanError)
		if e != nil {
			return e
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.scans[id]
	if !ok {
		return ports.ErrNotFound
	}
	switch r.Status {
	case "created", "parsing", "querying", "enriching":
	default:
		return ports.ErrNotFound
	}
	r.Status = status
	if r.CancelRequested {
		r.Status = "cancelled"
		r.Result = nil
		r.Error = nil
	} else {
		r.Result = rb
		r.Error = eb
	}
	if !r.CancelRequested && (status == "done" || status == "partial") {
		now := time.Now().UTC()
		r.CheckedAt = &now
	}
	s.scans[id] = r
	return nil
}
func (s *Store) Cancel(_ context.Context, id string) (ports.Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.scans[id]
	if !ok {
		return ports.Record{}, ports.ErrNotFound
	}
	switch r.Status {
	case "created":
		r.Status = "cancelled"
		r.CancelRequested = true
	case "parsing", "querying", "enriching":
		r.CancelRequested = true
	default:
		return clone(r), ports.ErrScanFinished
	}
	s.scans[id] = r
	return clone(r), nil
}
func (*Store) Ping(context.Context) error { return nil }
func (*Store) Close() error               { return nil }

var _ ports.Store = (*Store)(nil)
