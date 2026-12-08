package store

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/thangkes/SCS-System/server/internal/app"
)

// Máy đã duyệt gửi từ IP chưa khai báo: mở cảnh báo medium (trang Chờ duyệt), đổi IP lạ thì cập nhật, thêm IP vào
// siêu thị thì đóng ngay; máy quay về IP đã khai báo cũng đóng. PostgreSQL thật: cần SCS_TEST_DATABASE_URL.
func TestWANSeenOnPostgres(t *testing.T) {
	pool := testPool(t)
	migrateOnce(t, pool)
	ctx := context.Background()
	g := NewRegistry(pool)
	const wan, odd, odd2 = "203.0.113.40", "198.51.100.41", "198.51.100.42"
	if err := g.SaveStore(ctx, app.StoreInfo{Code: "34567", Name: "Siêu thị IP", IPs: []string{wan}}, "Quản trị"); err != nil {
		t.Fatal(err)
	}
	res, err := g.Enroll(ctx, enrollReq(t, "34567-TN1-PRI", wan))
	if err != nil {
		t.Fatal(err)
	}
	id := res.DeviceID
	if _, err := g.Approve(ctx, id, "Quản trị", ""); err != nil {
		t.Fatal(err)
	}
	hb := func(ip string) {
		t.Helper()
		if err := g.RecordHeartbeat(ctx, id, app.HeartbeatRecord{IP: netip.MustParseAddr(ip), AgentVersion: "t"}); err != nil {
			t.Fatal(err)
		}
	}
	type st struct {
		open int
		got  string
		sev  string
		occ  int
	}
	state := func() st {
		t.Helper()
		var s st
		pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE acked_at IS NULL),
				coalesce(max(detail->>'got') FILTER (WHERE acked_at IS NULL), ''),
				coalesce(max(severity) FILTER (WHERE acked_at IS NULL), ''),
				coalesce(max(occurrences) FILTER (WHERE acked_at IS NULL), 0)
			FROM alerts WHERE device_id = $1 AND kind = 'wan_ip_mismatch'`, id).Scan(&s.open, &s.got, &s.sev, &s.occ)
		return s
	}

	hb(wan)
	if s := state(); s.open != 0 {
		t.Fatalf("IP đúng: không cảnh báo: %+v", s)
	}
	hb(odd)
	if s := state(); s.open != 1 || s.got != odd || s.sev != "medium" {
		t.Fatalf("IP lạ: phải mở cảnh báo medium: %+v", s)
	}
	hb(odd) // cùng IP lạ: không ghi thêm
	if s := state(); s.occ != 1 {
		t.Fatalf("cùng IP lạ không cộng số lần: %+v", s)
	}
	hb(odd2)
	if s := state(); s.open != 1 || s.got != odd2 || s.occ != 2 {
		t.Fatalf("đổi sang IP lạ khác: cập nhật cảnh báo: %+v", s)
	}
	if p, err := g.Pulse(ctx, time.Time{}); err != nil || p.IPMismatch < 1 {
		t.Fatalf("pulse phải đếm IP lạ: %+v %v", p, err)
	}
	// Người quản trị thêm IP mới vào siêu thị → đóng ngay, không chờ heartbeat.
	if err := g.SaveStore(ctx, app.StoreInfo{Code: "34567", Name: "Siêu thị IP", IPs: []string{wan, odd2}}, "Quản trị"); err != nil {
		t.Fatal(err)
	}
	if s := state(); s.open != 0 {
		t.Fatalf("thêm IP vào siêu thị phải đóng cảnh báo: %+v", s)
	}
	var by string
	pool.QueryRow(ctx, `SELECT acked_by FROM alerts WHERE device_id = $1 AND kind = 'wan_ip_mismatch' ORDER BY id DESC LIMIT 1`, id).Scan(&by)
	if by != "cập nhật IP siêu thị: Quản trị" {
		t.Fatalf("người đóng: %q", by)
	}
	hb(odd2)
	if s := state(); s.open != 0 {
		t.Fatalf("IP đã khai báo: không mở lại: %+v", s)
	}
	// Máy quay về đường cũ (IP lạ rồi về IP chính) → tự đóng khi gọi về.
	hb(odd)
	if s := state(); s.open != 1 {
		t.Fatalf("IP lạ lần 2: %+v", s)
	}
	hb(wan)
	if s := state(); s.open != 0 {
		t.Fatalf("quay về IP đã khai báo phải đóng: %+v", s)
	}
	// Nạp file thông tin siêu thị cũng đóng.
	hb(odd)
	if err := g.SaveStores(ctx, []app.StoreInfo{{Code: "34567", Name: "Siêu thị IP", IPs: []string{wan, odd, odd2}}}, "Quản trị", "x.csv"); err != nil {
		t.Fatal(err)
	}
	if s := state(); s.open != 0 {
		t.Fatalf("nạp file có IP mới phải đóng: %+v", s)
	}
	// Danh sách cảnh báo mang trạng thái máy + lần liên lạc cuối; thu hồi máy đóng cảnh báo IP lạ.
	hb("192.0.2.77")
	list, err := g.ListAlerts(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range list {
		if a.DeviceID == id && a.Kind == "wan_ip_mismatch" {
			found = a.DeviceStatus == app.DeviceApproved && !a.LastSeen.IsZero()
		}
	}
	if !found {
		t.Fatalf("cảnh báo phải kèm trạng thái máy và lần liên lạc cuối: %+v", list)
	}
	if err := g.Revoke(ctx, id, "Quản trị"); err != nil {
		t.Fatal(err)
	}
	if s := state(); s.open != 0 {
		t.Fatalf("thu hồi máy phải đóng cảnh báo IP lạ: %+v", s)
	}
	// Dữ liệu cũ (trước 07/12): cảnh báo vẫn mở dù máy đã thu hồi → migration 0026 đóng.
	if _, err := pool.Exec(ctx, `INSERT INTO alerts (device_id, kind, severity, detail) VALUES ($1, 'wan_ip_mismatch', 'high', '{}')`, id); err != nil {
		t.Fatal(err)
	}
	sql, err := migrationFS.ReadFile("migrations/0026_close_stale_ip_alerts.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, string(sql)); err != nil {
		t.Fatal(err)
	}
	if s := state(); s.open != 0 {
		t.Fatalf("migration 0026 phải đóng cảnh báo cũ của máy đã thu hồi: %+v", s)
	}
}
