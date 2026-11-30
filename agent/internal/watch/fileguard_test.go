package watch

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testGuard(t *testing.T) (*fileGuard, string) {
	t.Helper()
	root := t.TempDir()
	etc := filepath.Join(root, "etc")
	for _, d := range []string{"sudoers.d", "systemd/system/multi-user.target.wants"} {
		if err := os.MkdirAll(filepath.Join(etc, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(etc, "sudoers"), "root ALL=(ALL) ALL\n")
	write(t, filepath.Join(etc, "sudoers.d", "README"), "x\n")
	write(t, filepath.Join(etc, "systemd/system/a.service"), "[Unit]\n")
	g := &fileGuard{
		paths: []guardPath{{filepath.Join(etc, "sudoers"), 0}, {filepath.Join(etc, "sudoers.d"), 1},
			{filepath.Join(etc, "systemd/system"), 2}, {filepath.Join(etc, "ld.so.preload"), 0}},
		critical: []string{filepath.Join(etc, "ld.so.preload")},
		pkgFiles: []string{filepath.Join(root, "dpkg.log")},
		state:    filepath.Join(root, "scan", "files.json"),
	}
	return g, etc
}

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestFileGuard(t *testing.T) {
	g, etc := testGuard(t)
	now := time.Now()
	if ev, err := g.check(now); ev != nil || err != nil {
		t.Fatalf("lần đầu chỉ ghi mốc: %v %v", ev, err)
	}
	if ev, _ := g.check(now.Add(30 * time.Second)); ev != nil {
		t.Fatalf("không đổi gì thì không báo: %+v", ev)
	}

	// Thêm file sudoers.d, sửa sudoers, thêm unit: một sự kiện high gom đủ.
	write(t, filepath.Join(etc, "sudoers.d", "evil"), "nguoidung ALL=(ALL) NOPASSWD: ALL\n")
	write(t, filepath.Join(etc, "sudoers"), "root ALL=(ALL) ALL\nnguoidung ALL=(ALL) ALL\n")
	write(t, filepath.Join(etc, "systemd/system/multi-user.target.wants/b.service"), "[Unit]\n")
	ev, _ := g.check(now.Add(time.Minute))
	if ev == nil || ev.Severity != "high" || ev.RuleID != FileGuardRule || ev.Count != 3 {
		t.Fatalf("phải báo high 3 mục: %+v", ev)
	}
	for _, want := range []string{"evil (mới)", "sudoers (đổi: nội dung", "b.service (mới)"} {
		if !strings.Contains(ev.Line, want) {
			t.Errorf("thiếu %q trong %q", want, ev.Line)
		}
	}

	// Đổi tiếp trong 5 phút: gom, chưa báo; quá 5 phút mới báo.
	if err := os.Remove(filepath.Join(etc, "sudoers.d", "evil")); err != nil {
		t.Fatal(err)
	}
	if ev, _ := g.check(now.Add(2 * time.Minute)); ev != nil {
		t.Fatalf("trong khoảng gom không báo: %+v", ev)
	}
	ev, _ = g.check(now.Add(7 * time.Minute))
	if ev == nil || !strings.Contains(ev.Line, "evil (bị xóa)") {
		t.Fatalf("hết khoảng gom phải báo phần cộng dồn: %+v", ev)
	}

	// Mốc lưu trên đĩa: agent khởi động lại không báo lại.
	g2 := &fileGuard{paths: g.paths, critical: g.critical, pkgFiles: g.pkgFiles, state: g.state}
	if ev, _ := g2.check(now.Add(8 * time.Minute)); ev != nil {
		t.Fatalf("khởi động lại không đổi gì thì không báo: %+v", ev)
	}

	// Trùng lúc dpkg chạy: low.
	write(t, g.pkgFiles[0], "install x\n")
	write(t, filepath.Join(etc, "systemd/system/c.service"), "[Unit]\n")
	ev, _ = g2.check(time.Now())
	if ev == nil || ev.Severity != "low" || !strings.Contains(ev.Line, "cập nhật gói") {
		t.Fatalf("đổi lúc dpkg chạy phải là low: %+v", ev)
	}

	// ld.so.preload xuất hiện: critical kể cả lúc dpkg chạy.
	write(t, filepath.Join(etc, "ld.so.preload"), "/lib/x.so\n")
	ev, _ = g2.check(time.Now().Add(10 * time.Minute))
	if ev == nil || ev.Severity != "critical" {
		t.Fatalf("ld.so.preload phải critical: %+v", ev)
	}
}

func TestFileGuardDescribe(t *testing.T) {
	a := fileFP{Mode: 0o644, Size: 10, Mtime: 1, Ctime: 1, Ino: 5}
	if d := describe(a, fileFP{Mode: 0o644, Size: 10, Mtime: 1, Ctime: 2, Ino: 5}); !strings.Contains(d, "ctime") {
		t.Errorf("chỉ ctime đổi: %q", d)
	}
	if d := describe(a, fileFP{Mode: 0o666, Size: 10, Mtime: 1, Ctime: 2, Ino: 5, UID: 1000}); !strings.Contains(d, "quyền") || !strings.Contains(d, "chủ 0:0 → 1000:0") {
		t.Errorf("quyền + chủ: %q", d)
	}
	if d := describe(a, fileFP{Mode: 0o644, Size: 10, Mtime: 1, Ctime: 2, Ino: 9}); !strings.Contains(d, "thay bằng file khác") {
		t.Errorf("inode đổi: %q", d)
	}
}

func TestFileGuardLineLimit(t *testing.T) {
	g := &fileGuard{pending: map[string]fileChange{}}
	for i := range 500 {
		g.pending[filepath.Join("/etc/cron.d", strings.Repeat("x", 20)+string(rune('a'+i%26))+time.Duration(i).String())] = fileChange{what: "mới"}
	}
	ev := g.event(time.Now())
	if len(ev.Line) > fileGuardLine+64 || !strings.Contains(ev.Line, "mục khác") || ev.Count != 500 {
		t.Fatalf("dòng mô tả phải bị cắt gọn: %d byte, count %d", len(ev.Line), ev.Count)
	}
}
