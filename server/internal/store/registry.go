package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/thangkes/SCS-System/common/fingerprint"
	"github.com/thangkes/SCS-System/common/protocol"
	"github.com/thangkes/SCS-System/server/internal/app"
	"github.com/thangkes/SCS-System/server/internal/periods"
)

// Registry là kho máy trên PostgreSQL (cài đặt app.Registry).
// Mỗi thao tác là một transaction; ràng buộc trong DB là chốt chặn cuối.
type Registry struct {
	pool *pgxpool.Pool
	// Policy: hạn tự đóng cảnh báo high và hạn mất liên lạc (zero = periods.DefaultPolicy).
	Policy periods.Policy
}

func NewRegistry(pool *pgxpool.Pool) *Registry { return &Registry{pool: pool} }

func (g *Registry) policy() periods.Policy {
	p := g.Policy
	if p.AutoClose <= 0 {
		p.AutoClose = periods.DefaultPolicy.AutoClose
	}
	if p.OfflineAfter <= 0 {
		p.OfflineAfter = periods.DefaultPolicy.OfflineAfter
	}
	return p
}

var _ app.Registry = (*Registry)(nil)

func (g *Registry) tx(ctx context.Context, fn func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, g.pool, fn)
}

func (g *Registry) Enroll(ctx context.Context, r app.EnrollRequest) (res app.EnrollResult, err error) {
	err = g.tx(ctx, func(tx pgx.Tx) error {
		var status string
		e := tx.QueryRow(ctx, `SELECT id, status FROM devices WHERE public_key = $1 FOR UPDATE`, r.PublicKey).
			Scan(&res.DeviceID, &status)
		switch {
		case e == nil:
			res.Status = status
			return g.enrollExisting(ctx, tx, res.DeviceID, status, r)
		case !errors.Is(e, pgx.ErrNoRows):
			return e
		}

		var pending int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM devices WHERE status = 'pending'`).Scan(&pending); err != nil {
			return err
		}
		if pending >= app.MaxPendingRequests {
			return app.ErrTooManyPending
		}
		if err := ensureStore(ctx, tx, r); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `
			INSERT INTO devices (hostname, hostname_ok, hostname_error, store_code, tn_no, tn_role,
				public_key, fingerprint, fp_components, os_version, agent_version, enroll_ip, last_seen, last_ip)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, now(), $12)
			RETURNING id`,
			r.Hostname, r.HostnameOK, nullStr(r.HostnameError), nullStr(r.StoreCode), nullInt(r.TN), nullStr(r.Role),
			r.PublicKey, r.Fingerprint, r.Components, r.OSVersion, r.AgentVersion, r.IP.String(),
		).Scan(&res.DeviceID); err != nil {
			return err
		}
		res.Status, res.New = app.DevicePending, true

		if err := raise(ctx, tx, res.DeviceID, r.StoreCode, "enroll_request", "medium",
			map[string]any{"hostname": r.Hostname, "ip": r.IP.String(), "key_id": app.KeyID(r.PublicKey)}); err != nil {
			return err
		}
		if !r.HostnameOK {
			if err := raise(ctx, tx, res.DeviceID, "", "hostname_invalid", "medium",
				map[string]any{"hostname": r.Hostname, "error": r.HostnameError}); err != nil {
				return err
			}
		}
		if err := checkWAN(ctx, tx, res.DeviceID, r.StoreCode, r.IP); err != nil {
			return err
		}
		return audit(ctx, tx, "agent", "device.enroll_request", res.DeviceID, r.StoreCode,
			map[string]any{"hostname": r.Hostname, "ip": r.IP.String()})
	})
	return res, err
}

// enrollExisting: máy đã có (cùng khóa) hỏi lại. Đang chờ duyệt thì cập nhật thông tin
// (kỹ thuật viên có thể vừa sửa hostname); trạng thái khác chỉ ghi lần cuối thấy.
func (g *Registry) enrollExisting(ctx context.Context, tx pgx.Tx, id int64, status string, r app.EnrollRequest) error {
	if status != app.DevicePending {
		_, err := tx.Exec(ctx, `UPDATE devices SET last_seen = now(), last_ip = $2 WHERE id = $1`, id, r.IP.String())
		return err
	}
	if err := ensureStore(ctx, tx, r); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `
		UPDATE devices SET hostname = $2, hostname_ok = $3, hostname_error = $4, store_code = $5, tn_no = $6,
			tn_role = $7, fingerprint = $8, fp_components = $9, os_version = $10, agent_version = $11,
			last_seen = now(), last_ip = $12
		WHERE id = $1`,
		id, r.Hostname, r.HostnameOK, nullStr(r.HostnameError), nullStr(r.StoreCode), nullInt(r.TN), nullStr(r.Role),
		r.Fingerprint, r.Components, r.OSVersion, r.AgentVersion, r.IP.String())
	return err
}

func ensureStore(ctx context.Context, tx pgx.Tx, r app.EnrollRequest) error {
	if r.StoreCode == "" {
		return nil
	}
	_, err := tx.Exec(ctx, `INSERT INTO stores (code) VALUES ($1) ON CONFLICT DO NOTHING`, r.StoreCode)
	return err
}

// checkWAN: siêu thị đã có IP WAN cố định mà máy gửi từ IP khác → cảnh báo trên web.
func checkWAN(ctx context.Context, tx pgx.Tx, deviceID int64, store string, ip netip.Addr) error {
	if store == "" {
		return nil
	}
	var wan *string
	var known bool
	if err := tx.QueryRow(ctx, `SELECT host(wan_ip), $2::inet = ANY(extra_ips) FROM stores WHERE code = $1`,
		store, ip.String()).Scan(&wan, &known); err != nil {
		return err
	}
	if wan == nil || *wan == ip.String() || known {
		return nil
	}
	// Mức medium (từ 07/12/2026, trước là high): hiện ở trang Chờ duyệt, không ở trang Cảnh báo.
	return raise(ctx, tx, deviceID, store, "wan_ip_mismatch", "medium",
		map[string]any{"expected": *wan, "got": ip.String()})
}

// wanSeen: máy ĐÃ DUYỆT gọi về (heartbeat) từ ip (từ 07/12/2026; trước đó chỉ so lúc xin đăng ký).
//   - Siêu thị có khai IP WAN mà ip không nằm trong danh sách (IP chính + IP thêm) → mở cảnh báo wan_ip_mismatch
//     mức medium (hiện ở trang Chờ duyệt); đang mở mà máy đổi sang IP lạ khác thì cập nhật IP trong cảnh báo.
//   - ip đã khớp (người quản trị thêm IP vào siêu thị, hoặc máy quay về đường cũ) hoặc siêu thị không khai IP →
//     tự đóng cảnh báo đang mở.
//
// Một câu SELECT mỗi heartbeat; chỉ ghi khi phải mở / đổi / đóng.
func wanSeen(ctx context.Context, tx pgx.Tx, deviceID int64, ip netip.Addr) error {
	var store, wan *string
	var bad, open bool
	err := tx.QueryRow(ctx, `
		SELECT d.store_code, host(s.wan_ip),
		       coalesce(s.wan_ip IS NOT NULL AND NOT ($2::inet = s.wan_ip OR $2::inet = ANY(s.extra_ips)), false),
		       EXISTS (SELECT 1 FROM alerts a WHERE a.device_id = $1 AND a.kind = 'wan_ip_mismatch' AND a.acked_at IS NULL)
		FROM devices d LEFT JOIN stores s ON s.code = d.store_code
		WHERE d.id = $1`, deviceID, ip.String()).Scan(&store, &wan, &bad, &open)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	switch {
	case bad && !open:
		return raise(ctx, tx, deviceID, *store, "wan_ip_mismatch", "medium",
			map[string]any{"expected": *wan, "got": ip.String()})
	case bad:
		d, _ := json.Marshal(map[string]any{"expected": *wan, "got": ip.String()})
		_, err = tx.Exec(ctx, `UPDATE alerts SET detail = $2, last_at = now(), occurrences = occurrences + 1
			WHERE device_id = $1 AND kind = 'wan_ip_mismatch' AND acked_at IS NULL AND detail->>'got' IS DISTINCT FROM $3`,
			deviceID, d, ip.String())
		return err
	case open:
		_, err = tx.Exec(ctx, `UPDATE alerts SET acked_at = now(), acked_by = 'máy gửi từ IP đã khai báo'
			WHERE device_id = $1 AND kind = 'wan_ip_mismatch' AND acked_at IS NULL`, deviceID)
		return err
	}
	return nil
}

// closeWANMatched: vừa lưu IP của các siêu thị codes → đóng ngay cảnh báo wan_ip_mismatch của máy thuộc các siêu thị
// đó mà IP gần nhất nay đã khớp (hoặc siêu thị không còn khai IP), không chờ heartbeat sau.
func closeWANMatched(ctx context.Context, tx pgx.Tx, codes []string, by string) error {
	_, err := tx.Exec(ctx, `
		UPDATE alerts a SET acked_at = now(), acked_by = $2
		FROM devices d JOIN stores s ON s.code = d.store_code
		WHERE a.device_id = d.id AND a.kind = 'wan_ip_mismatch' AND a.acked_at IS NULL AND s.code = ANY($1)
		  AND (s.wan_ip IS NULL OR d.last_ip IS NULL OR d.last_ip = s.wan_ip OR d.last_ip = ANY(s.extra_ips))`,
		codes, "cập nhật IP siêu thị: "+by)
	return err
}

// raise mở cảnh báo; đã có cảnh báo cùng loại đang mở cho máy thì tăng số lần.
func raise(ctx context.Context, tx pgx.Tx, deviceID int64, store, kind, severity string, detail map[string]any) error {
	d, _ := json.Marshal(detail)
	_, err := tx.Exec(ctx, `
		INSERT INTO alerts (device_id, store_code, kind, severity, detail) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (device_id, kind) WHERE acked_at IS NULL AND kind <> 'event'
		DO UPDATE SET last_at = now(), occurrences = alerts.occurrences + 1, detail = EXCLUDED.detail`,
		deviceID, nullStr(store), kind, severity, d)
	return err
}

func audit(ctx context.Context, tx pgx.Tx, actor, action string, deviceID int64, store string, detail map[string]any) error {
	if detail == nil {
		detail = map[string]any{}
	}
	d, _ := json.Marshal(detail)
	_, err := tx.Exec(ctx, `INSERT INTO audit (actor, action, device_id, store_code, detail) VALUES ($1, $2, $3, $4, $5)`,
		actor, action, nullInt64(deviceID), nullStr(store), d)
	return err
}

func (g *Registry) SetCertSerial(ctx context.Context, id int64, serial string, notAfter time.Time) error {
	return g.tx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE devices SET cert_serial = $2, cert_expires = $3 WHERE id = $1 AND status = 'approved'`,
			id, serial, notAfter)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return app.ErrWrongState
		}
		return audit(ctx, tx, "system", "device.cert_issued", id, "", map[string]any{"serial": serial,
			"het_han": notAfter.UTC().Format(time.RFC3339)})
	})
}

// MaxListDevices: số máy tối đa một lần liệt kê theo trạng thái. Trước 01/12/2026 là 1000 — vượt 1000 máy thì
// máy đăng ký sớm nhất biến mất khỏi trang Máy / Sức khỏe, Tổng quan đếm dừng ở 1000, bấm cảnh báo của máy đó báo
// "không tìm thấy". Đặt trên quy mô dự kiến (khoảng 25.000 máy); trang Máy vẫn cần phân trang phía server sau này.
const MaxListDevices = 50000

func (g *Registry) ListDevices(ctx context.Context, status string) ([]app.Device, error) {
	return g.queryDevices(ctx, `d.status = $1`, MaxListDevices, status)
}

// GetDevice: một máy theo mã, mọi trạng thái (chi tiết máy khi bấm cảnh báo; sau khi duyệt / thay thế).
func (g *Registry) GetDevice(ctx context.Context, id int64) (app.Device, error) {
	list, err := g.queryDevices(ctx, `d.id = $1`, 1, id)
	if err != nil {
		return app.Device{}, err
	}
	if len(list) == 0 {
		return app.Device{}, app.ErrNotFound
	}
	return list[0], nil
}

// queryDevices: danh sách máy theo điều kiện where (tham số $1 = arg).
func (g *Registry) queryDevices(ctx context.Context, where string, limit int, arg any) ([]app.Device, error) {
	rows, err := g.pool.Query(ctx, `
		SELECT d.id, d.hostname, d.hostname_ok, coalesce(d.hostname_error, ''), coalesce(d.store_code, ''),
		       coalesce(d.tn_no, 0), coalesce(d.tn_role, ''), d.status, d.public_key, d.fingerprint,
		       d.os_version, d.agent_version, host(d.enroll_ip), coalesce(host(s.wan_ip), ''),
		       d.requested_at, d.decided_at, coalesce(d.decided_by, ''), d.last_seen, coalesce(host(d.last_ip), ''), d.test_ring,
		       st.rules, coalesce(d.auto_note, ''), d.cert_expires, st.health,
		       coalesce(d.replaces_device, 0), coalesce(rb.id, 0),
		       c.id, coalesce(c.hostname, ''), c.last_seen, c.fp_components, d.fp_components
		FROM devices d LEFT JOIN stores s ON s.code = d.store_code
		LEFT JOIN device_status st ON st.device_id = d.id
		LEFT JOIN LATERAL (SELECT n.id FROM devices n WHERE n.replaces_device = d.id ORDER BY n.id DESC LIMIT 1) rb ON true
		-- Máy chờ duyệt trùng hostname / vị trí TN với máy đang hoạt động: gợi ý thay thế (cài lại máy).
		LEFT JOIN LATERAL (
			SELECT o.id, o.hostname, o.last_seen, o.fp_components FROM devices o
			WHERE d.status = 'pending' AND o.status = 'approved' AND o.id <> d.id
			  AND (upper(o.hostname) = upper(d.hostname)
			       OR (d.store_code IS NOT NULL AND d.tn_no IS NOT NULL AND o.store_code = d.store_code AND o.tn_no = d.tn_no))
			ORDER BY (upper(o.hostname) = upper(d.hostname)) DESC, o.id DESC LIMIT 1) c ON true
		WHERE `+where+`
		ORDER BY d.requested_at DESC
		LIMIT `+strconv.Itoa(limit), arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []app.Device
	for rows.Next() {
		var dv app.Device
		var pub []byte
		var decided, seen *time.Time
		var rules []byte
		var certExp *time.Time
		var health []byte
		var candID *int64
		var candHost string
		var candSeen *time.Time
		var candFP, myFP []byte
		if err := rows.Scan(&dv.ID, &dv.Hostname, &dv.HostnameOK, &dv.HostnameError, &dv.StoreCode, &dv.TN, &dv.Role,
			&dv.Status, &pub, &dv.Fingerprint, &dv.OSVersion, &dv.AgentVersion, &dv.EnrollIP, &dv.StoreWANIP,
			&dv.RequestedAt, &decided, &dv.DecidedBy, &seen, &dv.LastIP, &dv.TestRing, &rules, &dv.AutoNote, &certExp, &health,
			&dv.ReplacesDevice, &dv.ReplacedBy, &candID, &candHost, &candSeen, &candFP, &myFP); err != nil {
			return nil, err
		}
		if candID != nil {
			var oldC, newC fingerprint.Components
			_ = json.Unmarshal(candFP, &oldC)
			_ = json.Unmarshal(myFP, &newC)
			rc := &app.ReplaceCandidate{ID: *candID, Hostname: candHost}
			rc.Hardware, rc.Same, rc.Diff = app.CompareHardware(newC, oldC)
			if candSeen != nil {
				rc.LastSeen = candSeen.UTC().Format(time.RFC3339)
			}
			dv.Replace = rc
		}
		if len(rules) > 0 {
			var r protocol.RuleSetReport
			if json.Unmarshal(rules, &r) == nil {
				dv.Rules = &r
			}
		}
		dv.KeyID = app.KeyID(pub)
		if len(health) > 0 {
			dv.Health = health
		}
		if certExp != nil {
			dv.CertExpires = *certExp
		}
		if decided != nil {
			dv.DecidedAt = *decided
		}
		if seen != nil {
			dv.LastSeen = *seen
		}
		out = append(out, dv)
	}
	return out, rows.Err()
}

// ReplaceApprove: thu hồi máy cũ đang hoạt động, duyệt máy mới (cài lại máy) trong một transaction.
func (g *Registry) ReplaceApprove(ctx context.Context, newID, oldID int64, by, storeOverride string) (app.Device, error) {
	err := g.tx(ctx, func(tx pgx.Tx) error {
		var oStatus, oHost string
		var oStore *string
		var oTN *int16
		var oRing bool
		e := tx.QueryRow(ctx, `SELECT status, hostname, store_code, tn_no, test_ring FROM devices WHERE id = $1 FOR UPDATE`, oldID).
			Scan(&oStatus, &oHost, &oStore, &oTN, &oRing)
		switch {
		case errors.Is(e, pgx.ErrNoRows):
			return app.ErrNotFound
		case e != nil:
			return e
		case oStatus != app.DeviceApproved:
			return fmt.Errorf("%w (máy cũ không còn hoạt động)", app.ErrWrongState)
		}
		var nStatus, nHost string
		var nStore *string
		var nTN *int16
		e = tx.QueryRow(ctx, `SELECT status, hostname, store_code, tn_no FROM devices WHERE id = $1 FOR UPDATE`, newID).
			Scan(&nStatus, &nHost, &nStore, &nTN)
		switch {
		case errors.Is(e, pgx.ErrNoRows):
			return app.ErrNotFound
		case e != nil:
			return e
		case nStatus != app.DevicePending:
			return app.ErrWrongState
		}
		samePos := oStore != nil && nStore != nil && oTN != nil && nTN != nil && *oStore == *nStore && *oTN == *nTN
		if !strings.EqualFold(oHost, nHost) && !samePos {
			return fmt.Errorf("%w: máy cũ không trùng hostname hay vị trí TN với máy mới", app.ErrWrongState)
		}
		if _, err := tx.Exec(ctx, `UPDATE devices SET status = 'revoked', decided_at = now(), decided_by = $2 WHERE id = $1`,
			oldID, by); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE alerts SET acked_at = now(), acked_by = $2
			WHERE device_id = $1 AND kind = 'wan_ip_mismatch' AND acked_at IS NULL`, oldID, by); err != nil {
			return err
		}
		if err := audit(ctx, tx, by, "device.revoke", oldID, deref(oStore), map[string]any{"replaced_by": newID, "ly_do": "cài lại máy"}); err != nil {
			return err
		}
		if storeOverride == "" && nStore == nil && oStore != nil {
			storeOverride = *oStore // hostname mới sai quy ước: dùng siêu thị của máy cũ
		}
		if _, err := approveTx(ctx, tx, newID, by, storeOverride, map[string]any{"replaces": oldID}); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE devices SET replaces_device = $2, test_ring = $3 WHERE id = $1`, newID, oldID, oRing); err != nil {
			return err
		}
		// Cấu hình riêng theo máy (dịch vụ theo dõi, nhãn, bộ rule gán riêng) chuyển sang máy mới.
		if _, err := tx.Exec(ctx, `
			INSERT INTO agent_config (scope, scope_key, watch_services, labels, rule_set, updated_at, updated_by)
			SELECT 'device', $2, watch_services, labels, rule_set, now(), $3 FROM agent_config WHERE scope = 'device' AND scope_key = $1
			ON CONFLICT (scope, scope_key) DO NOTHING`, strconv.FormatInt(oldID, 10), strconv.FormatInt(newID, 10), by); err != nil {
			return err
		}
		return audit(ctx, tx, by, "device.replace", newID, deref(nStore), map[string]any{"old": oldID, "new": newID})
	})
	if err != nil {
		return app.Device{}, err
	}
	return g.approvedDevice(ctx, newID)
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func (g *Registry) Approve(ctx context.Context, id int64, by, storeOverride string) (dev app.Device, err error) {
	err = g.tx(ctx, func(tx pgx.Tx) error {
		_, err := approveTx(ctx, tx, id, by, storeOverride, nil)
		return err
	})
	if err != nil {
		return app.Device{}, err
	}
	return g.approvedDevice(ctx, id)
}

func (g *Registry) approvedDevice(ctx context.Context, id int64) (app.Device, error) {
	d, err := g.GetDevice(ctx, id)
	if err != nil {
		return app.Device{}, err
	}
	if d.Status != app.DeviceApproved {
		return app.Device{}, app.ErrNotFound
	}
	return d, nil
}

// approveTx: duyệt một máy đang chờ trong transaction tx (người duyệt hoặc duyệt tự động). Trả mã siêu thị.
func approveTx(ctx context.Context, tx pgx.Tx, id int64, by, storeOverride string, detail map[string]any) (string, error) {
	var status, store, enrollIP string
	err := func() error {
		e := tx.QueryRow(ctx, `SELECT status, coalesce(store_code, ''), host(enroll_ip) FROM devices WHERE id = $1 FOR UPDATE`, id).
			Scan(&status, &store, &enrollIP)
		switch {
		case errors.Is(e, pgx.ErrNoRows):
			return app.ErrNotFound
		case e != nil:
			return e
		case status != app.DevicePending:
			return app.ErrWrongState
		}
		if store == "" {
			store = storeOverride
		}
		if store == "" {
			return app.ErrNeedStore
		}
		if _, err := tx.Exec(ctx, `INSERT INTO stores (code) VALUES ($1) ON CONFLICT DO NOTHING`, store); err != nil {
			return err
		}
		// Máy đầu tiên được duyệt của siêu thị đặt IP WAN cố định.
		if _, err := tx.Exec(ctx, `UPDATE stores SET wan_ip = $2, updated_at = now() WHERE code = $1 AND wan_ip IS NULL`,
			store, enrollIP); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE devices SET status = 'approved', store_code = $2, decided_at = now(), decided_by = $3, auto_note = NULL
			WHERE id = $1`,
			id, store, by); err != nil {
			var pe *pgconn.PgError
			if errors.As(err, &pe) && pe.Code == "23505" { // unique_violation: trùng hostname / vị trí TN
				return fmt.Errorf("%w (%s)", app.ErrConflict, pe.ConstraintName)
			}
			return err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE alerts SET acked_at = now(), acked_by = $2
			WHERE device_id = $1 AND kind = 'enroll_request' AND acked_at IS NULL`, id, by); err != nil {
			return err
		}
		return audit(ctx, tx, by, "device.approve", id, store, detail)
	}()
	return store, err
}

func (g *Registry) setStatus(ctx context.Context, id int64, by, from, to, action string) error {
	return g.tx(ctx, func(tx pgx.Tx) error {
		var status string
		e := tx.QueryRow(ctx, `SELECT status FROM devices WHERE id = $1 FOR UPDATE`, id).Scan(&status)
		switch {
		case errors.Is(e, pgx.ErrNoRows):
			return app.ErrNotFound
		case e != nil:
			return e
		case status != from:
			return app.ErrWrongState
		}
		if _, err := tx.Exec(ctx, `UPDATE devices SET status = $2, decided_at = now(), decided_by = $3 WHERE id = $1`,
			id, to, by); err != nil {
			return err
		}
		// Từ chối / thu hồi: đóng luôn cảnh báo "IP chưa khai báo" của máy (máy không còn gửi, không còn gì để duyệt).
		if _, err := tx.Exec(ctx, `
			UPDATE alerts SET acked_at = now(), acked_by = $2
			WHERE device_id = $1 AND kind IN ('enroll_request', 'wan_ip_mismatch') AND acked_at IS NULL`, id, by); err != nil {
			return err
		}
		return audit(ctx, tx, by, action, id, "", nil)
	})
}

func (g *Registry) Reject(ctx context.Context, id int64, by string) error {
	return g.setStatus(ctx, id, by, app.DevicePending, app.DeviceRejected, "device.reject")
}

func (g *Registry) Revoke(ctx context.Context, id int64, by string) error {
	return g.setStatus(ctx, id, by, app.DeviceApproved, app.DeviceRevoked, "device.revoke")
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func nullInt(n int) any {
	if n == 0 {
		return nil
	}
	return n
}

func (g *Registry) ListAlerts(ctx context.Context, includeAcked bool) ([]app.Alert, error) {
	rows, err := g.pool.Query(ctx, `
		SELECT a.id, coalesce(a.device_id, 0), coalesce(d.hostname, ''), coalesce(a.store_code, d.store_code, ''),
		       a.kind, a.severity, a.created_at, a.last_at, a.occurrences, a.detail, a.acked_at, coalesce(a.acked_by, ''),
		       coalesce(a.period_id, 0), coalesce(hp.handling, ''), coalesce(hp.handling_by, ''), hp.handling_at,
		       coalesce(hp.handling_note, ''),
		       CASE WHEN a.period_id IS NULL THEN NULL ELSE (
		         SELECT jsonb_agg(x) FROM (
		           SELECT r.key AS rule, r.value->>'severity' AS severity,
		                  coalesce((r.value->>'count')::int, 0) AS count, r.value->'last' AS last,
		                  left(coalesce(r.value->>'sample', ''), 400) AS sample
		           FROM device_periods p, jsonb_each(p.rules) r
		           WHERE p.id = a.period_id
		           ORDER BY CASE r.value->>'severity' WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3
		                    WHEN 'low' THEN 2 ELSE 1 END DESC, 3 DESC
		           LIMIT 3) x) END,
		       coalesce(d.status, ''), d.last_seen,
		       CASE WHEN a.period_id IS NULL THEN NULL ELSE (
		         SELECT jsonb_object_agg(r.key, coalesce(r.value->>'severity', '')) FROM device_periods p, jsonb_each(p.rules) r
		         WHERE p.id = a.period_id) END,
		       coalesce(hp.last_serious, hp.started_at), hp.offline_since
		FROM alerts a LEFT JOIN devices d ON d.id = a.device_id LEFT JOIN device_periods hp ON hp.id = a.period_id
		WHERE $1 OR a.acked_at IS NULL
		ORDER BY a.last_at DESC
		LIMIT CASE WHEN $1 THEN 500 ELSE 5000 END`, includeAcked) // đang mở: tới 5000 (nhiều máy cùng mất liên lạc)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []app.Alert
	for rows.Next() {
		var a app.Alert
		var acked, hndAt, seen, quiet, offSince *time.Time
		var detail, reasons, ruleSev []byte
		if err := rows.Scan(&a.ID, &a.DeviceID, &a.Hostname, &a.StoreCode, &a.Kind, &a.Severity, &a.CreatedAt,
			&a.LastAt, &a.Occurrences, &detail, &acked, &a.AckedBy, &a.PeriodID, &a.Handling, &a.HandlingBy, &hndAt,
			&a.HandlingNote, &reasons, &a.DeviceStatus, &seen, &ruleSev, &quiet, &offSince); err != nil {
			return nil, err
		}
		if seen != nil {
			a.LastSeen = *seen
		}
		if len(ruleSev) > 0 && json.Unmarshal(ruleSev, &a.RuleSeverity) == nil {
			for id := range a.RuleSeverity {
				a.RuleIDs = append(a.RuleIDs, id)
			}
			slices.Sort(a.RuleIDs)
		}
		if quiet != nil {
			a.QuietSince = *quiet
		}
		if offSince != nil {
			a.OfflineSince = *offSince
		}
		if hndAt != nil {
			a.HandlingAt = *hndAt
		}
		if len(reasons) > 0 {
			_ = json.Unmarshal(reasons, &a.Reasons) // lỗi định dạng thì bỏ phần lý do, vẫn hiện cảnh báo
		}
		a.Detail = detail
		if acked != nil {
			a.AckedAt = *acked
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (g *Registry) AckAlert(ctx context.Context, id int64, by string) error {
	return g.tx(ctx, func(tx pgx.Tx) error {
		var acked *time.Time
		var deviceID, periodID *int64
		var kind string
		e := tx.QueryRow(ctx, `SELECT acked_at, device_id, kind, period_id FROM alerts WHERE id = $1 FOR UPDATE`, id).
			Scan(&acked, &deviceID, &kind, &periodID)
		switch {
		case errors.Is(e, pgx.ErrNoRows):
			return app.ErrNotFound
		case e != nil:
			return e
		case acked != nil:
			return app.ErrWrongState
		}
		// Cảnh báo của một giai đoạn alert đang mở: xác nhận = "Đã xử lý" (đóng giai đoạn, mở OK).
		if kind == "event" && periodID != nil {
			err := resolvePeriod(ctx, tx, g.policy(), *periodID, by, "", periods.ResolutionFixed)
			if !errors.Is(err, app.ErrWrongState) {
				return err
			}
			// Giai đoạn đã đóng (dữ liệu cũ): chỉ xác nhận cảnh báo như bình thường.
		}
		if _, err := tx.Exec(ctx, `UPDATE alerts SET acked_at = now(), acked_by = $2 WHERE id = $1`, id, by); err != nil {
			return err
		}
		var dev int64
		if deviceID != nil {
			dev = *deviceID
		}
		_, err := tx.Exec(ctx, `INSERT INTO audit (actor, action, device_id, detail) VALUES ($1, 'alert.ack', $2, $3)`,
			by, nullInt64(dev), fmt.Sprintf(`{"alert_id":%d}`, id))
		return err
	})
}

func nullInt64(n int64) any {
	if n == 0 {
		return nil
	}
	return n
}

func (g *Registry) AgentAuth(ctx context.Context, id int64) (app.AgentAuth, error) {
	var a app.AgentAuth
	var serial *string
	err := g.pool.QueryRow(ctx, `SELECT public_key, status, cert_serial FROM devices WHERE id = $1`, id).
		Scan(&a.PublicKey, &a.Status, &serial)
	if errors.Is(err, pgx.ErrNoRows) {
		return a, app.ErrNotFound
	}
	if serial != nil {
		a.CertSerial = *serial
	}
	return a, err
}

// ---------------------------------------------------------------- bản agent, phát hành, cấu hình

func (g *Registry) AddRelease(ctx context.Context, r app.Release) error {
	_, err := g.pool.Exec(ctx, `
		INSERT INTO agent_releases (version, arch, sha256, size, sig) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (version, arch) DO NOTHING`, r.Version, r.Arch, r.SHA256, r.Size, r.Sig)
	return err
}

func (g *Registry) ListReleases(ctx context.Context) ([]app.Release, error) {
	rows, err := g.pool.Query(ctx, `
		SELECT version, arch, sha256, size, sig, created_at FROM agent_releases
		ORDER BY created_at DESC, version DESC, arch LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []app.Release
	for rows.Next() {
		var r app.Release
		if err := rows.Scan(&r.Version, &r.Arch, &r.SHA256, &r.Size, &r.Sig, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (g *Registry) GetRelease(ctx context.Context, version, arch string) (app.Release, error) {
	var r app.Release
	err := g.pool.QueryRow(ctx, `
		SELECT version, arch, sha256, size, sig, created_at FROM agent_releases WHERE version = $1 AND arch = $2`,
		version, arch).Scan(&r.Version, &r.Arch, &r.SHA256, &r.Size, &r.Sig, &r.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, app.ErrNotFound
	}
	return r, err
}

func (g *Registry) GetRollout(ctx context.Context) (app.Rollout, error) {
	var ro app.Rollout
	rows, err := g.pool.Query(ctx, `SELECT ring, coalesce(version, '') FROM agent_rollout`)
	if err != nil {
		return ro, err
	}
	defer rows.Close()
	for rows.Next() {
		var ring, v string
		if err := rows.Scan(&ring, &v); err != nil {
			return ro, err
		}
		if ring == app.RingTest {
			ro.Test = v
		} else {
			ro.All = v
		}
	}
	return ro, rows.Err()
}

func (g *Registry) SetRollout(ctx context.Context, ring, version, by string) error {
	return g.tx(ctx, func(tx pgx.Tx) error {
		if version != "" {
			var n int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM agent_releases WHERE version = $1`, version).Scan(&n); err != nil {
				return err
			}
			if n == 0 {
				return app.ErrNotFound
			}
		}
		tag, err := tx.Exec(ctx, `UPDATE agent_rollout SET version = $2, updated_at = now(), updated_by = $3 WHERE ring = $1`,
			ring, nullStr(version), by)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return app.ErrNotFound
		}
		return audit(ctx, tx, by, "agent.rollout", 0, "", map[string]any{"ring": ring, "version": version})
	})
}

func (g *Registry) SetTestRing(ctx context.Context, id int64, on bool, by string) error {
	return g.tx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE devices SET test_ring = $2 WHERE id = $1`, id, on)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return app.ErrNotFound
		}
		return audit(ctx, tx, by, "device.test_ring", id, "", map[string]any{"on": on})
	})
}

func (g *Registry) AgentPlan(ctx context.Context, id int64, arch string) (app.AgentPlan, error) {
	var plan app.AgentPlan
	var store *string
	var testRing bool
	err := g.pool.QueryRow(ctx, `SELECT store_code, test_ring FROM devices WHERE id = $1`, id).Scan(&store, &testRing)
	if errors.Is(err, pgx.ErrNoRows) {
		return plan, app.ErrNotFound
	}
	if err != nil {
		return plan, err
	}
	ro, err := g.GetRollout(ctx)
	if err != nil {
		return plan, err
	}
	target := ro.All
	if testRing && ro.Test != "" {
		target = ro.Test
	}
	if target != "" {
		r, err := g.GetRelease(ctx, target, arch)
		switch {
		case err == nil:
			plan.Release = &r
		case !errors.Is(err, app.ErrNotFound):
			return plan, err
		}
	}
	// Cấu hình: lấy cấp cụ thể nhất có giá trị (máy > siêu thị > chung).
	storeKey := ""
	if store != nil {
		storeKey = *store
	}
	err = g.pool.QueryRow(ctx, `
		SELECT watch_services FROM agent_config
		WHERE watch_services IS NOT NULL AND (
			(scope = 'device' AND scope_key = $1) OR (scope = 'store' AND scope_key = $2) OR scope = 'global')
		ORDER BY CASE scope WHEN 'device' THEN 0 WHEN 'store' THEN 1 ELSE 2 END
		LIMIT 1`, fmt.Sprint(id), storeKey).Scan(&plan.WatchServices)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return plan, err
	}
	// Bộ rule: cấp cụ thể nhất có gán (máy > siêu thị > chung).
	err = g.pool.QueryRow(ctx, `
		SELECT rule_set FROM agent_config
		WHERE rule_set IS NOT NULL AND (
			(scope = 'device' AND scope_key = $1) OR (scope = 'store' AND scope_key = $2) OR scope = 'global')
		ORDER BY CASE scope WHEN 'device' THEN 0 WHEN 'store' THEN 1 ELSE 2 END
		LIMIT 1`, fmt.Sprint(id), storeKey).Scan(&plan.RuleSet)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return plan, err
	}
	// Nhãn máy: gộp theo từng khóa, cấp cụ thể hơn ghi đè (chung < siêu thị < máy).
	rows, err := g.pool.Query(ctx, `
		SELECT labels FROM agent_config
		WHERE labels IS NOT NULL AND (
			(scope = 'device' AND scope_key = $1) OR (scope = 'store' AND scope_key = $2) OR scope = 'global')
		ORDER BY CASE scope WHEN 'global' THEN 0 WHEN 'store' THEN 1 ELSE 2 END`, fmt.Sprint(id), storeKey)
	if err != nil {
		return plan, err
	}
	defer rows.Close()
	for rows.Next() {
		var m map[string]string
		if err := rows.Scan(&m); err != nil {
			return plan, err
		}
		for k, v := range m {
			if plan.Labels == nil {
				plan.Labels = map[string]string{}
			}
			plan.Labels[k] = v
		}
	}
	return plan, rows.Err()
}

func (g *Registry) ListConfigs(ctx context.Context) ([]app.ConfigEntry, error) {
	rows, err := g.pool.Query(ctx, `
		SELECT scope, scope_key, watch_services, labels, coalesce(rule_set, ''), updated_at, updated_by FROM agent_config
		ORDER BY CASE scope WHEN 'global' THEN 0 WHEN 'store' THEN 1 ELSE 2 END, scope_key LIMIT 5000`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []app.ConfigEntry
	for rows.Next() {
		var c app.ConfigEntry
		if err := rows.Scan(&c.Scope, &c.Key, &c.WatchServices, &c.Labels, &c.RuleSet, &c.UpdatedAt, &c.UpdatedBy); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (g *Registry) SetConfig(ctx context.Context, c app.ConfigEntry) error {
	return g.tx(ctx, func(tx pgx.Tx) error {
		var err error
		if c.WatchServices == nil {
			// Bỏ dịch vụ theo dõi ở cấp này; dòng không còn nhãn thì xóa hẳn.
			_, err = tx.Exec(ctx, `UPDATE agent_config SET watch_services = NULL, updated_at = now(), updated_by = $3
				WHERE scope = $1 AND scope_key = $2`, c.Scope, c.Key, c.UpdatedBy)
			if err == nil {
				_, err = tx.Exec(ctx, `DELETE FROM agent_config WHERE scope = $1 AND scope_key = $2
					AND watch_services IS NULL AND labels IS NULL AND rule_set IS NULL`, c.Scope, c.Key)
			}
		} else {
			_, err = tx.Exec(ctx, `
				INSERT INTO agent_config (scope, scope_key, watch_services, updated_by) VALUES ($1, $2, $3, $4)
				ON CONFLICT (scope, scope_key) DO UPDATE SET watch_services = EXCLUDED.watch_services,
					updated_at = now(), updated_by = EXCLUDED.updated_by`, c.Scope, c.Key, c.WatchServices, c.UpdatedBy)
		}
		if err != nil {
			return err
		}
		return audit(ctx, tx, c.UpdatedBy, "agent.config", 0, "",
			map[string]any{"scope": c.Scope, "key": c.Key, "watch_services": c.WatchServices})
	})
}

func (g *Registry) SetLabels(ctx context.Context, c app.ConfigEntry) error {
	return g.tx(ctx, func(tx pgx.Tx) error {
		var err error
		if c.Labels == nil {
			_, err = tx.Exec(ctx, `UPDATE agent_config SET labels = NULL, updated_at = now(), updated_by = $3
				WHERE scope = $1 AND scope_key = $2`, c.Scope, c.Key, c.UpdatedBy)
			if err == nil {
				_, err = tx.Exec(ctx, `DELETE FROM agent_config WHERE scope = $1 AND scope_key = $2
					AND watch_services IS NULL AND labels IS NULL AND rule_set IS NULL`, c.Scope, c.Key)
			}
		} else {
			raw, merr := json.Marshal(c.Labels)
			if merr != nil {
				return merr
			}
			_, err = tx.Exec(ctx, `
				INSERT INTO agent_config (scope, scope_key, labels, updated_by) VALUES ($1, $2, $3::jsonb, $4)
				ON CONFLICT (scope, scope_key) DO UPDATE SET labels = EXCLUDED.labels,
					updated_at = now(), updated_by = EXCLUDED.updated_by`, c.Scope, c.Key, string(raw), c.UpdatedBy)
		}
		if err != nil {
			return err
		}
		return audit(ctx, tx, c.UpdatedBy, "agent.labels", 0, "",
			map[string]any{"scope": c.Scope, "key": c.Key, "labels": c.Labels})
	})
}

func (g *Registry) SetRuleSet(ctx context.Context, c app.ConfigEntry) error {
	return g.tx(ctx, func(tx pgx.Tx) error {
		var err error
		if c.RuleSet == "" {
			_, err = tx.Exec(ctx, `UPDATE agent_config SET rule_set = NULL, updated_at = now(), updated_by = $3
				WHERE scope = $1 AND scope_key = $2`, c.Scope, c.Key, c.UpdatedBy)
			if err == nil {
				_, err = tx.Exec(ctx, `DELETE FROM agent_config WHERE scope = $1 AND scope_key = $2
					AND watch_services IS NULL AND labels IS NULL AND rule_set IS NULL`, c.Scope, c.Key)
			}
		} else {
			_, err = tx.Exec(ctx, `
				INSERT INTO agent_config (scope, scope_key, rule_set, updated_by) VALUES ($1, $2, $3, $4)
				ON CONFLICT (scope, scope_key) DO UPDATE SET rule_set = EXCLUDED.rule_set,
					updated_at = now(), updated_by = EXCLUDED.updated_by`, c.Scope, c.Key, c.RuleSet, c.UpdatedBy)
		}
		if err != nil {
			return err
		}
		return audit(ctx, tx, c.UpdatedBy, "agent.rule_set", 0, "",
			map[string]any{"scope": c.Scope, "key": c.Key, "rule_set": c.RuleSet})
	})
}
