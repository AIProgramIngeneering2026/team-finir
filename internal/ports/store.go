package ports

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
)

type Record struct {
	ID              string          `json:"id"`
	OriginRequestID string          `json:"-"`
	Project         string          `json:"project"`
	Filename        string          `json:"filename"`
	Manifest        []byte          `json:"-"`
	RequestHash     string          `json:"-"`
	Status          string          `json:"status"`
	CreatedAt       time.Time       `json:"created_at"`
	CheckedAt       *time.Time      `json:"checked_at,omitempty"`
	Result          json.RawMessage `json:"-"`
	Error           json.RawMessage `json:"-"`
	Attempts        int             `json:"-"`
	CancelRequested bool            `json:"cancel_requested"`
}

var ErrIdempotencyConflict = errors.New("idempotency key reused")
var ErrNotFound = errors.New("scan not found")
var ErrScanFinished = errors.New("scan is already finished")

func RequestHash(filename string, body []byte) string {
	h := sha256.New()
	_, _ = h.Write([]byte(filename))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

type Store interface {
	Create(context.Context, Record, string) (Record, bool, error)
	Get(context.Context, string) (Record, error)
	List(context.Context, string, int, int) ([]Record, bool, error)
	Pending(context.Context) ([]Record, error)
	Recover(context.Context) error
	SetStatus(context.Context, string, string) error
	Finish(context.Context, string, string, any, any) error
	Cancel(context.Context, string) (Record, error)
	Ping(context.Context) error
}
