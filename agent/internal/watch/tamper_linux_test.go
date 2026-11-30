//go:build linux

package watch

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thangkes/SCS-System/common/protocol"
	"github.com/thangkes/SCS-System/common/rules"
)

// tamperCase: mở tailer trên file log, làm một thao tác, gọi checkRotate, trả các sự kiện agent tự sinh.
func tamperCase(t *testing.T, do func(p string), checks int) []protocol.LogEvent {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "auth.log")
	if err := os.WriteFile(p, []byte(strings.Repeat("dong log\n", 50)), 0o644); err != nil {
		t.Fatal(err)
	}
	var got []protocol.LogEvent
	out := make(chan rules.Line, 1024)
	tl := &tailer{path: p, pos: loadPositions(filepath.Join(dir, "pos.json")), out: out, log: quiet,
		alert: func(e protocol.LogEvent) { got = append(got, e) }}
	tl.open()
	if tl.f == nil {
		t.Fatal("không mở được file")
	}
	defer func() {
		if tl.f != nil {
			tl.f.Close()
		}
	}()
	do(p)
	ctx := context.Background()
	for range checks {
		tl.drain(ctx)
		tl.checkRotate(ctx)
		if tl.f == nil {
			tl.open()
		}
	}
	return got
}

func TestTamper(t *testing.T) {
	// logrotate kiểu đổi tên + tạo mới: không báo.
	if ev := tamperCase(t, func(p string) {
		must(t, os.Rename(p, p+".1"))
		must(t, os.WriteFile(p, nil, 0o644))
	}, 2); len(ev) != 0 {
		t.Errorf("logrotate đổi tên không được báo: %+v", ev)
	}
	// logrotate copytruncate (có .1 vừa tạo) : không báo.
	if ev := tamperCase(t, func(p string) {
		b, _ := os.ReadFile(p)
		must(t, os.WriteFile(p+".1", b, 0o644))
		must(t, os.Truncate(p, 0))
	}, 2); len(ev) != 0 {
		t.Errorf("copytruncate không được báo: %+v", ev)
	}
	// Cắt ngắn không có file xoay: báo.
	ev := tamperCase(t, func(p string) { must(t, os.Truncate(p, 10)) }, 2)
	if len(ev) != 1 || ev[0].RuleID != LogTamperRule || !strings.Contains(ev[0].Line, "cắt ngắn") {
		t.Errorf("cắt ngắn phải báo: %+v", ev)
	}
	// Sửa kiểu sed -i (file mới thay vào, không có file xoay): báo.
	ev = tamperCase(t, func(p string) {
		must(t, os.WriteFile(p+"~new", []byte("da sua\n"), 0o644))
		must(t, os.Rename(p+"~new", p))
	}, 2)
	if len(ev) != 1 || !strings.Contains(ev[0].Line, "inode mới") {
		t.Errorf("thay file phải báo: %+v", ev)
	}
}

func TestTamperGone(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "syslog")
	must(t, os.WriteFile(p, []byte("x\n"), 0o644))
	var got []protocol.LogEvent
	tl := &tailer{path: p, pos: loadPositions(filepath.Join(dir, "pos.json")), out: make(chan rules.Line, 8),
		log: quiet, alert: func(e protocol.LogEvent) { got = append(got, e) }}
	tl.open()
	defer tl.f.Close()
	must(t, os.Remove(p))
	tl.checkRotate(context.Background())
	tl.goneSince = time.Now().Add(-tamperGone - time.Second) // giả như đã mất quá 5 phút
	tl.checkRotate(context.Background())
	tl.checkRotate(context.Background())
	if len(got) != 1 || !strings.Contains(got[0].Line, "bị xóa") {
		t.Fatalf("file biến mất quá 5 phút phải báo đúng một lần: %+v", got)
	}
	// Tạo lại: không báo thêm.
	must(t, os.WriteFile(p, []byte("moi\n"), 0o644))
	tl.checkRotate(context.Background())
	if len(got) != 1 {
		t.Fatalf("tạo lại sau khi đã báo xóa không báo thêm: %+v", got)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Chạy tay trên Linux thật (scratchpad tamper.sh): SCS_REAL_TEST=1.
func TestRealLogrotate(t *testing.T) {
	if os.Getenv("SCS_REAL_TEST") == "" {
		t.Skip("chỉ chạy tay")
	}
	for _, mode := range []string{"create", "copytruncate", "create\n  compress", "copytruncate\n  compress"} {
		dir := t.TempDir()
		p := filepath.Join(dir, "app.log")
		must(t, os.WriteFile(p, []byte(strings.Repeat("dong\n", 100)), 0o644))
		conf := filepath.Join(dir, "lr.conf")
		must(t, os.WriteFile(conf, []byte(p+" {\n  rotate 3\n  "+mode+"\n  missingok\n}\n"), 0o644))
		var got []protocol.LogEvent
		tl := &tailer{path: p, pos: loadPositions(filepath.Join(dir, "pos.json")), out: make(chan rules.Line, 4096),
			log: quiet, alert: func(e protocol.LogEvent) { got = append(got, e) }}
		tl.open()
		out, err := exec.Command("logrotate", "-f", "-s", filepath.Join(dir, "lr.state"), conf).CombinedOutput()
		if err != nil {
			t.Fatalf("logrotate: %v %s", err, out)
		}
		for range 3 {
			tl.drain(context.Background())
			tl.checkRotate(context.Background())
			if tl.f == nil {
				tl.open()
			}
		}
		if tl.f != nil {
			tl.f.Close()
		}
		t.Logf("RESULT logrotate %-22q sự kiện=%d %v", strings.ReplaceAll(mode, "\n  ", "+"), len(got), got)
		if len(got) != 0 {
			t.Errorf("logrotate %q không được báo", mode)
		}
	}
}

func TestRealFileGuard(t *testing.T) {
	if os.Getenv("SCS_REAL_TEST") == "" {
		t.Skip("chỉ chạy tay")
	}
	g := newFileGuard(os.Getenv("SCS_GUARD_DIR"))
	snap, err := g.snapshot(g.paths)
	n := 0
	for p := range snap {
		if strings.HasPrefix(p, "/etc/sudoers.d/") || strings.HasPrefix(p, "/var/spool/cron/crontabs/") {
			n++
		}
	}
	ev, _ := g.check(time.Now())
	t.Logf("RESULT uid=%d mục=%d (trong sudoers.d / crontabs: %d) lỗi=%v sự_kiện=%v", os.Geteuid(), len(snap), n, err, ev)
}
