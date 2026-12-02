package watch

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeBoot thay phần đọc hệ điều hành; trả hàm khôi phục.
func fakeBoot(t *testing.T, id *string, journal *string, jerr *error, unsafe *int64) {
	t.Helper()
	oid, oup, oj, ou := readBootID, readUptime, prevJournal, readUnsafe
	readBootID = func() (string, error) { return *id, nil }
	readUptime = func() (time.Duration, error) { return 10 * time.Minute, nil }
	prevJournal = func(context.Context) (string, error) { return *journal, *jerr }
	readUnsafe = func() *int64 { return unsafe }
	t.Cleanup(func() { readBootID, readUptime, prevJournal, readUnsafe = oid, oup, oj, ou })
}

func TestBootGuard(t *testing.T) {
	dir := t.TempDir()
	id, journal := "boot-1", ""
	var jerr error
	var unsafe *int64
	fakeBoot(t, &id, &journal, &jerr, unsafe)
	now := time.Date(2026, 12, 2, 8, 0, 0, 0, time.UTC)
	ctx := context.Background()

	// Lần đầu: chỉ ghi mốc.
	g := newBootGuard(dir)
	if ev, err := g.start(ctx, now); err != nil || ev != nil {
		t.Fatalf("lần đầu: ev=%v err=%v", ev, err)
	}
	g.alive(now.Add(2 * time.Hour))

	// Cùng boot_id (agent tự khởi động lại): không báo.
	g = newBootGuard(dir)
	if ev, _ := g.start(ctx, now.Add(3*time.Hour)); ev != nil {
		t.Fatalf("cùng boot: %v", ev)
	}

	// Lịch reboot đúng quy trình: không báo (kể cả có "Power Button" lúc khởi động, "mce:" lúc khởi động).
	id = "boot-2"
	journal = "2026-12-02T05:00:00+0700 h kernel: input: Power Button as /devices/LNXPWRBN\n" +
		"2026-12-02T05:00:00+0700 h kernel: mce: CPU supports 10 MCE banks\n" +
		"2026-12-02T05:05:00+0700 h systemd[1]: Reached target reboot.target - System Reboot.\n" +
		"2026-12-02T05:05:01+0700 h systemd-journald[300]: Journal stopped\n"
	g = newBootGuard(dir)
	if ev, _ := g.start(ctx, now.Add(4*time.Hour)); ev != nil {
		t.Fatalf("reboot đúng quy trình bị báo: %s", ev.Line)
	}

	// Mất điện: nhật ký dừng giữa chừng, có dấu hiệu treo.
	id = "boot-3"
	journal = "2026-12-02T09:00:00+0700 h kernel: watchdog: BUG: soft lockup - CPU#1 stuck\n" +
		"2026-12-02T09:00:05+0700 h CRON[1]: pam_unix(cron:session): session opened\n"
	n := int64(42)
	unsafe = &n
	readUnsafe = func() *int64 { return unsafe }
	g = newBootGuard(dir)
	ev, _ := g.start(ctx, now.Add(5*time.Hour))
	if ev == nil || ev.RuleID != UncleanRule || ev.Severity != "high" {
		t.Fatalf("mất điện: %+v", ev)
	}
	for _, want := range []string{"tắt đột ngột", "Agent còn chạy lúc", "soft lockup", "Dòng nhật ký cuối", "SMART NVMe: 42"} {
		if !strings.Contains(ev.Line, want) {
			t.Fatalf("thiếu %q trong: %s", want, ev.Line)
		}
	}

	// Tắt bằng nút nguồn (có qua quy trình): POWERKEY, high; lần thứ 2 trong 30 ngày.
	id = "boot-4"
	journal = "2026-12-02T10:00:00+0700 h systemd-logind[500]: Power key pressed short.\n" +
		"2026-12-02T10:00:00+0700 h systemd-logind[500]: System is powering down.\n" +
		"2026-12-02T10:00:03+0700 h systemd-journald[300]: Journal stopped\n"
	g = newBootGuard(dir)
	ev, _ = g.start(ctx, now.Add(6*time.Hour))
	if ev == nil || ev.RuleID != PowerKeyRule || !strings.Contains(ev.Line, "bấm nút nguồn") || !strings.Contains(ev.Line, "Lần thứ 2") {
		t.Fatalf("nút nguồn: %+v", ev)
	}

	// Không đọc được nhật ký: dựa vào dấu dừng của agent.
	id, journal, jerr = "boot-5", "", errors.New("no persistent journal")
	g.stop(now.Add(7 * time.Hour)) // agent dừng đúng cách ở boot-4
	g = newBootGuard(dir)
	if ev, _ := g.start(ctx, now.Add(8*time.Hour)); ev != nil {
		t.Fatalf("có dấu dừng đúng cách mà vẫn báo: %+v", ev)
	}
	id = "boot-6" // boot-5 không có dấu dừng
	g = newBootGuard(dir)
	if ev, _ := g.start(ctx, now.Add(9*time.Hour)); ev == nil || ev.RuleID != UncleanRule || !strings.Contains(ev.Line, "Không đọc được nhật ký") {
		t.Fatalf("không nhật ký, không dấu dừng: %+v", ev)
	}
	if _, err := filepath.Abs(dir); err != nil {
		t.Fatal(err)
	}
}
