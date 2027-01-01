package journal

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/guanzihao166/Minging_Net_v2_agent/internal/wire"
	bolt "github.com/sagernet/bbolt"
	"time"
)

type Event struct {
	At         time.Time `json:"at"`
	Kind       string    `json:"kind"`
	Message    string    `json:"message,omitempty"`
	Proof      string    `json:"proof,omitempty"`
	InboundID  int64     `json:"inbound_id,omitempty"`
	UserID     int64     `json:"user_id,omitempty"`
	Epoch      int64     `json:"epoch,omitempty"`
	Generation uint64    `json:"generation,omitempty"`
	Upload     int64     `json:"upload,omitempty"`
	Download   int64     `json:"download,omitempty"`
	Billed     int64     `json:"billed,omitempty"`
}
type Batch struct {
	ID    string  `json:"id"`
	Items []Event `json:"items"`
}

// Aggregate closed local grants in the same durable transaction that
// retires them. No per-packet backlog, and no changes to a batch in flight.
func queueUsage(tx *bolt.Tx, e Entry) error {
	b := tx.Bucket([]byte("pending_ops"))
	proof := e.Report.Offline.Proof
	sum := sha256.Sum256([]byte(proof))
	key := append(rawKey(e), sum[:]...)
	key = binary.BigEndian.AppendUint64(key, uint64(e.Report.Offline.At.Unix()/60))
	item := Event{Kind: "usage", At: e.Report.Offline.At, Proof: proof, InboundID: e.Request.InboundID, UserID: e.Request.UserID, Epoch: e.Request.Epoch, Generation: e.Generation}
	if raw := b.Get(key); raw != nil {
		if err := json.Unmarshal(raw, &item); err != nil {
			return err
		}
	}
	item.Upload += e.Report.Upload
	item.Download += e.Report.Download
	item.Billed += billedOfflineBytes(e.Report.Upload+e.Report.Download, e.OfflineMultiplier)
	data, err := json.Marshal(item)
	if err != nil {
		return err
	}
	return b.Put(key, data)
}
func addEvent(tx *bolt.Tx, kind, msg string) error {
	b := tx.Bucket([]byte("pending_ops"))
	n, err := b.NextSequence()
	if err != nil {
		return err
	}
	raw, err := json.Marshal(Event{Kind: kind, At: time.Now().UTC(), Message: msg})
	if err != nil {
		return err
	}
	// Bounded ring only for diagnostic events; never overwrite usage records.
	return b.Put(binary.BigEndian.AppendUint64([]byte{255}, n%4096), raw)
}
func (s *Store) Event(kind, msg string) {
	if s != nil {
		_ = s.db.Update(func(tx *bolt.Tx) error { return addEvent(tx, kind, msg) })
	}
}
func (s *Store) Pending() (batch Batch, err error) {
	err = s.db.Update(func(tx *bolt.Tx) error {
		state := tx.Bucket([]byte("state"))
		if raw := state.Get([]byte("ops_out")); len(raw) != 0 {
			return json.Unmarshal(raw, &batch)
		}
		b := tx.Bucket([]byte("pending_ops"))
		cur := b.Cursor()
		var keys [][]byte
		for k, v := cur.First(); k != nil && len(keys) < 128; k, v = cur.Next() {
			var item Event
			if e := json.Unmarshal(v, &item); e != nil {
				return e
			}
			keys = append(keys, bytes.Clone(k))
			batch.Items = append(batch.Items, item)
		}
		if len(keys) == 0 {
			return nil
		}
		for _, k := range keys {
			if e := b.Delete(k); e != nil {
				return e
			}
		}
		id := make([]byte, 16)
		if _, e := rand.Read(id); e != nil {
			return e
		}
		batch.ID = hex.EncodeToString(id)
		raw, e := json.Marshal(batch)
		if e != nil {
			return e
		}
		return state.Put([]byte("ops_out"), raw)
	})
	return
}
func (s *Store) Confirm(id string, at, credited time.Time) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		state := tx.Bucket([]byte("state"))
		raw := state.Get([]byte("ops_out"))
		var batch Batch
		if json.Unmarshal(raw, &batch) != nil || id == "" || id != batch.ID {
			return errors.New("missing batch acknowledgement")
		}
		if credited.IsZero() {
			return errors.New("missing controller commit time")
		}
		for _, v := range batch.Items {
			if v.Kind == "usage" {
				k := append(binary.BigEndian.AppendUint64(nil, uint64(credited.UnixNano())), id...)
				if err := tx.Bucket([]byte("ops_credited")).Put(k, raw); err != nil {
					return err
				}
				break
			}
		}
		key := append(binary.BigEndian.AppendUint64(nil, uint64(at.Unix())), id...)
		if err := tx.Bucket([]byte("ops_history")).Put(key, raw); err != nil {
			return err
		}
		return state.Delete([]byte("ops_out"))
	})
}
func (s *Store) Prune(now time.Time) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("ops_history"))
		cutoff := now.Add(-24 * time.Hour).Unix()
		for n := 0; n < 1000; n++ {
			k, _ := b.Cursor().First()
			if len(k) < 8 || int64(binary.BigEndian.Uint64(k)) >= cutoff {
				break
			}
			if e := b.Delete(k); e != nil {
				return e
			}
		}
		return nil
	})
}
func (s *Store) Denial(key string, set bool) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("denials"))
		if !set {
			return b.Delete([]byte(key))
		}
		return b.Put([]byte(key), []byte{1})
	})
}
func (s *Store) Denied(key string) bool {
	var denied bool
	err := s.db.View(func(tx *bolt.Tx) error { denied = tx.Bucket([]byte("denials")).Get([]byte(key)) != nil; return nil })
	return err != nil || denied
}

// An ACK alone does not refresh a cached remaining quota. Keep the amount
// held until a snapshot issued after the transaction has been persisted.
func releaseCredits(tx *bolt.Tx, issued time.Time) error {
	b := tx.Bucket([]byte("ops_credited"))
	for {
		k, raw := b.Cursor().First()
		if len(k) < 8 || int64(binary.BigEndian.Uint64(k)) >= issued.UnixNano() {
			return nil
		}
		var batch Batch
		if err := json.Unmarshal(raw, &batch); err != nil {
			return err
		}
		for _, v := range batch.Items {
			if v.Kind != "usage" {
				continue
			}
			e := Entry{Generation: v.Generation, Request: wire.GrantRequest{UserID: v.UserID, Epoch: v.Epoch, InboundID: v.InboundID}}
			if err := changeOfflineBudget(tx, e, -v.Upload-v.Download, -v.Billed); err != nil {
				return err
			}
		}

		if err := b.Delete(k); err != nil {
			return err
		}
	}
}
