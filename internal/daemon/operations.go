package daemon

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/guanzihao166/Minging_Net_v2_agent/internal/control"

	"github.com/guanzihao166/Minging_Net_v2_agent/internal/wire"
)

func (d *Daemon) connections(w http.ResponseWriter, r *http.Request) {
	s := d.engine.Snapshot()
	rows := d.tracker.Active()
	json.NewEncoder(w).Encode(map[string]any{"items": rows, "offline": d.tracker.Offline(), "expires": s.Deadline(), "hours": s.OfflineHours, "bytes": s.OfflineBytes, "accept_new": s.AcceptNew})
}
func (d *Daemon) disconnect(w http.ResponseWriter, r *http.Request) {
	var x struct {
		ID string `json:"id"`
	}
	if json.NewDecoder(r.Body).Decode(&x) != nil || len(x.ID) != 32 {
		http.Error(w, "invalid flow", 400)
		return
	}
	if !d.tracker.Disconnect(x.ID) {
		http.Error(w, "connection ended", 404)
		return
	}
	json.NewEncoder(w).Encode(map[string]bool{"ok": true})
}
func socket(dir string) string { return filepath.Join(dir, "offline.sock") }
func RenewOffline(dir string) error {
	c, err := net.DialTimeout("unix", socket(dir), 3*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err = io.WriteString(c, "renew\n"); err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(c, 500))
	if err != nil {
		return err
	}
	var res struct {
		Until time.Time
		Error string
	}
	if json.Unmarshal(raw, &res) != nil || res.Until.IsZero() {
		return fmt.Errorf("续约失败：%s", res.Error)
	}
	fmt.Println("离线凭证有效期已更新至", res.Until.Local().Format(time.RFC3339))
	return nil
}
func (d *Daemon) manual(ctx context.Context) {
	path := socket(d.config.StateDirectory)
	// The state directory is private and usage.db already holds the exclusive
	// daemon lock. Never listen on TCP for this emergency operation.
	if st, e := os.Lstat(path); e == nil && st.Mode()&os.ModeSocket != 0 {
		_ = os.Remove(path)
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		d.store.Event("warning", "本地续约接口启动失败")
		return
	}
	defer l.Close()
	if os.Chmod(path, 0600) != nil {
		return
	}
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	for {
		c, e := l.Accept()
		if e != nil {
			return
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		var req [6]byte
		if _, e = io.ReadFull(c, req[:]); e == nil && string(req[:]) == "renew\n" {
			end, err := d.renew(ctx)
			if err != nil {
				json.NewEncoder(c).Encode(map[string]string{"error": err.Error()})
			} else {
				json.NewEncoder(c).Encode(map[string]time.Time{"until": end})
			}
		}
		c.Close()
	}
}
func (d *Daemon) renew(ctx context.Context) (time.Time, error) {
	var zero time.Time
	if !d.tracker.Offline() {
		return zero, errors.New("仅主控网络不可用且有缓存授权时允许续约")
	}
	job, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	var snap wire.Snapshot
	err := d.client.Do(job, "GET", "/api/agent/config", nil, &snap)
	if !control.Unavailable(err) {
		if err != nil {
			d.tracker.ControlFailure(err)
		}
		return zero, errors.New("主控已可达或拒绝了请求")
	}
	return d.engine.RenewOffline(d.store.PersistManual, d.tracker.Offline)
}
func (d *Daemon) flushOperations(ctx context.Context) error {
	for i := 0; i < 32; i++ {
		if d.tracker.Offline() || !d.engine.Snapshot().ValidUntil.After(time.Now()) || d.engine.Snapshot().Restoring {
			return nil
		}
		batch, e := d.store.Pending()
		if e != nil || batch.ID == "" {
			return e
		}
		var ack struct {
			ID       string    `json:"id"`
			Credited time.Time `json:"credited"`
		}
		box, e := sealOperations(d.config.Token, batch)
		if e != nil {
			return e
		}
		if e = d.client.Do(ctx, "POST", "/api/agent/operations", map[string]string{"box": box}, &ack); e != nil {
			return e
		}
		if ack.ID != batch.ID {
			return errors.New("operation receipt mismatch")
		}
		if e = d.store.Confirm(ack.ID, time.Now(), ack.Credited); e != nil {
			return e
		}
	}
	return nil
}
func (d *Daemon) runOperations(ctx context.Context) {
	go d.manual(ctx)
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	last := time.Time{}
	for ctx.Err() == nil {
		if time.Since(last) > time.Minute {
			_ = d.store.Prune(time.Now())
			last = time.Now()
		}
		job, cancel := context.WithTimeout(ctx, 8*time.Second)
		if err := d.flushOperations(job); err != nil && ctx.Err() == nil {
			d.error("运行日志或离线流量同步失败，等待重试")
		}
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func sealOperations(token string, batch any) (string, error) {
	raw, err := json.Marshal(batch)
	if err != nil {
		return "", err
	}
	key := sha256.Sum256([]byte("agent-ops-v1:" + token))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(g.Seal(nonce, nonce, raw, []byte("agent-ops-v1"))), nil
}
