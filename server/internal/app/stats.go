package app

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/thangkes/SCS-System/server/internal/httpx"
)

// dbSizer: kho máy đo được dung lượng DB (PostgreSQL).
type dbSizer interface {
	DBSize(ctx context.Context) (int64, error)
}

// statsAPI: GET /admin/v1/server/stats — số liệu máy server, mạng, hoạt động SCS (chỉ đọc).
// Dung lượng DB hỏi tối đa mỗi phút một lần.
func statsAPI(d Deps) func(http.ResponseWriter, *http.Request) {
	var mu sync.Mutex
	var dbSize int64 = -1
	var dbAt time.Time
	var certs []certInfo
	var certsAt time.Time
	return func(w http.ResponseWriter, r *http.Request) {
		if d.Stats == nil {
			httpx.WriteError(w, http.StatusServiceUnavailable, "tiến trình này không thu số liệu server")
			return
		}
		mu.Lock()
		if sz, ok := d.Registry.(dbSizer); ok && time.Since(dbAt) > time.Minute {
			ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
			if n, err := sz.DBSize(ctx); err == nil {
				dbSize = n
			}
			cancel()
			dbAt = time.Now()
		}
		size := dbSize
		if time.Since(certsAt) > time.Hour {
			certs, certsAt = readCerts(d), time.Now()
		}
		cs := certs
		mu.Unlock()
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "stats": d.Stats.Snapshot(), "db_size": size, "certs": cs})
	}
}

// certInfo: hạn một chứng chỉ của server, để web nhắc gia hạn (log chỉ cảnh báo khi còn dưới 7 ngày, ít ai đọc).
type certInfo struct {
	Name     string    `json:"name"`
	File     string    `json:"file"`
	NotAfter time.Time `json:"not_after,omitzero"`
	Error    string    `json:"error,omitempty"`
}

// readCerts: chứng chỉ server (cổng 6222 + web 7222) và CA cấp chứng chỉ agent. Đọc file, không đụng khóa.
func readCerts(d Deps) []certInfo {
	if d.Cfg == nil {
		return nil
	}
	out := []certInfo{}
	add := func(name, file string) {
		if file == "" {
			return
		}
		c := certInfo{Name: name, File: file}
		if na, err := certNotAfter(file); err != nil {
			c.Error = "không đọc được file chứng chỉ"
			d.Log.Warn("không đọc được chứng chỉ để kiểm hạn", "file", file, "err", err)
		} else {
			c.NotAfter = na
		}
		out = append(out, c)
	}
	add("Chứng chỉ server (cổng agent 6222 và web 7222)", d.Cfg.TLSCert)
	add("CA cấp chứng chỉ cho agent", d.Cfg.CACert)
	return out
}

func certNotAfter(file string) (time.Time, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return time.Time{}, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return time.Time{}, errNoPEM
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return time.Time{}, err
	}
	return c.NotAfter, nil
}

var errNoPEM = errors.New("không có khối PEM")
