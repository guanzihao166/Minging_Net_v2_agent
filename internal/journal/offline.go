package journal

import (
	"encoding/binary"
	"errors"
	"time"

	"github.com/guanzihao166/Minging_Net_v2_agent/internal/wire"
	bolt "github.com/sagernet/bbolt"
)

// Limit the unacknowledged raw traffic for one entitlement on this node,
// including 0x inbounds. Billed traffic is also bounded by the cached quota.

var ErrOfflineBudget = errors.New("offline usage allowance exhausted")

// ReserveOffline is separate from remote grant intents. A lost remote response
// can leave a reservation pending, but its ID is never reused for local traffic.
func (s *Store) ReserveOffline(req wire.GrantRequest, a wire.OfflineAllowance, userExpiry time.Time) (wire.Grant, error) {
	if req.Bytes < 1 || req.Bytes > 1<<20 || req.UserID != a.UserID || req.InboundID != a.InboundID || req.Epoch != a.Epoch || a.Proof == "" || a.MaxBilledBytes < 0 || a.Multiplier < 0 || a.Multiplier > 10000 {
		return wire.Grant{}, errors.New("invalid offline usage allowance")
	}
	e := Entry{Generation: a.Generation, Request: req, State: "inflight", OfflineMultiplier: a.Multiplier}
	err := s.db.Update(func(tx *bolt.Tx) error {
		if tx.Bucket([]byte("grants")).Get([]byte(req.ID)) != nil {
			return errors.New("duplicate offline grant id")
		}
		raw, billed, err := offlineBudget(tx, e)
		if err != nil {
			return err
		}
		n := min(req.Bytes, a.Limit-raw)
		if a.Multiplier > 0 {
			available := max(int64(0), a.MaxBilledBytes-billed)
			// n is bounded before multiplication.
			if billedOfflineBytes(n, a.Multiplier) > available {
				n = available * 100 / a.Multiplier
			}
		}
		if n <= 0 {
			return ErrOfflineBudget
		}
		at := time.Now().UTC().Truncate(time.Microsecond)
		expires := at.Add(2 * time.Second)
		if userExpiry.Before(expires) {
			expires = userExpiry
		}
		if !expires.After(at.Add(200 * time.Millisecond)) {
			return ErrOfflineBudget
		}
		e.Grant = wire.Grant{ID: req.ID, Bytes: n, ExpiresAt: expires}
		e.Report = wire.GrantReport{ID: req.ID, Offline: &wire.OfflineUsage{At: at, Proof: a.Proof}}
		if err := putGrant(tx, e); err != nil {
			return err
		}
		return changeOfflineBudget(tx, e, n, billedOfflineBytes(n, a.Multiplier))
	})
	if err != nil {
		return wire.Grant{}, err
	}
	return e.Grant, nil
}

func billedOfflineBytes(n, multiplier int64) int64 {
	return (n*multiplier + 99) / 100
}

func offlineKey(e Entry) []byte {
	var key [16]byte
	binary.BigEndian.PutUint64(key[:8], uint64(e.Request.UserID))
	binary.BigEndian.PutUint64(key[8:], uint64(e.Request.Epoch))
	return key[:]
}

// The raw cap belongs to a credential. The billed cap belongs to the
// subscription across all inbounds and cannot be reset by a local renewal.
func rawKey(e Entry) []byte {
	k := binary.BigEndian.AppendUint64(offlineKey(e), uint64(e.Request.InboundID))
	return binary.BigEndian.AppendUint64(k, e.Generation)
}
func offlineBudget(tx *bolt.Tx, e Entry) (raw, billed int64, err error) {
	read := func(bucket string, k []byte) int64 {
		data := tx.Bucket([]byte(bucket)).Get(k)
		if data == nil {
			return 0
		}
		if len(data) != 8 {
			err = errors.New("invalid offline counter")
			return 0
		}
		return int64(binary.BigEndian.Uint64(data))
	}
	raw = read("offline_raw", rawKey(e))
	billed = read("offline_budget", offlineKey(e))
	return
}
func changeOfflineBudget(tx *bolt.Tx, e Entry, dr, db int64) error {
	r, b, err := offlineBudget(tx, e)
	if err != nil {
		return err
	}
	write := func(bucket string, key []byte, v int64) error {
		if v < 0 {
			return errors.New("invalid offline counter")
		}
		buck := tx.Bucket([]byte(bucket))
		if v == 0 {
			return buck.Delete(key)
		}
		return buck.Put(key, binary.BigEndian.AppendUint64(nil, uint64(v)))
	}
	if err = write("offline_raw", rawKey(e), r+dr); err != nil {
		return err
	}
	return write("offline_budget", offlineKey(e), b+db)
}

func (s *Store) Available(a wire.OfflineAllowance) bool {
	if s == nil || a.Proof == "" {
		return false
	}
	var available bool
	err := s.db.View(func(tx *bolt.Tx) error {
		raw, billed, e := offlineBudget(tx, Entry{Generation: a.Generation, Request: wire.GrantRequest{UserID: a.UserID, InboundID: a.InboundID, Epoch: a.Epoch}})
		available = raw < a.Limit && (a.Multiplier == 0 || a.MaxBilledBytes-billed >= billedOfflineBytes(1, a.Multiplier))
		return e
	})
	return err == nil && available
}
