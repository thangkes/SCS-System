package watch

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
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
	write(t, filepath.Join(etc, "hosts"), "127.0.0.1 localhost\n")
	g := &fileGuard{
		paths: []guardPath{{path: filepath.Join(etc, "sudoers")}, {path: filepath.Join(etc, "sudoers.d"), depth: 1},
			{path: filepath.Join(etc, "systemd/system"), depth: 2, noisy: true}, {path: filepath.Join(etc, "hosts"), noisy: true},
			{path: filepath.Join(etc, "ld.so.preload")}},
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

	// Nhóm nghiêm (sudoers.d, sudoers) + nhóm hay tự ghi (unit): một sự kiện high, mục nghiêm lên đầu.
	write(t, filepath.Join(etc, "sudoers.d", "evil"), "nguoidung ALL=(ALL) NOPASSWD: ALL\n")
	write(t, filepath.Join(etc, "sudoers"), "root ALL=(ALL) ALL\nnguoidung ALL=(ALL) ALL\n")
	write(t, filepath.Join(etc, "systemd/system/multi-user.target.wants/b.service"), "[Unit]\n")
	ev, _ := g.check(now.Add(time.Minute))
	if ev == nil || ev.Severity != "high" || ev.RuleID != FileGuardRule || ev.Count != 3 {
		t.Fatalf("phải báo high 3 mục: %+v", ev)
	}
	for _, want := range []string{"[high] ", "evil (mới)", "sudoers (đổi: nội dung", "b.service (mới)"} {
		if !strings.Contains(ev.Line, want) {
			t.Errorf("thiếu %q trong %q", want, ev.Line)
		}
	}
	if strings.Index(ev.Line, "b.service") < strings.Index(ev.Line, "evil") {
		t.Errorf("mục high phải lên trước mục low: %q", ev.Line)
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

	// Nhóm hay tự ghi: sửa nội dung (tool công ty ghi hosts, thêm unit) chỉ là low.
	write(t, filepath.Join(etc, "hosts"), "127.0.0.1 localhost\n127.0.1.1 may-moi\n")
	write(t, filepath.Join(etc, "systemd/system/c.service"), "[Unit]\n")
	ev, _ = g2.check(now.Add(20 * time.Minute))
	// Windows báo mọi file 0666 (trông như ai cũng ghi được): chỉ kiểm mức trên máy có quyền kiểu Unix.
	if runtime.GOOS != "windows" && (ev == nil || ev.Severity != "low" || strings.Contains(ev.Line, "[")) {
		t.Fatalf("nhóm hay tự ghi đổi nội dung phải là low: %+v", ev)
	}
	if ev == nil || !strings.Contains(ev.Line, "hosts (đổi: nội dung)") {
		t.Fatalf("phải ghi nhận hosts đổi: %+v", ev)
	}

	// Nhóm nghiêm lúc dpkg chạy: low, có ghi chú.
	write(t, g.pkgFiles[0], "install x\n")
	dpkgAt := now.Add(25 * time.Minute) // dpkg vừa ghi log lúc 25 phút (sau lần báo trước 5 phút)
	must2(t, os.Chtimes(g.pkgFiles[0], dpkgAt, dpkgAt))
	write(t, filepath.Join(etc, "sudoers.d", "pkg"), "x\n")
	ev, _ = g2.check(dpkgAt.Add(time.Minute))
	if ev == nil || ev.Severity != "low" || !strings.Contains(ev.Line, "cập nhật gói") {
		t.Fatalf("nhóm nghiêm đổi lúc dpkg chạy phải là low: %+v", ev)
	}

	// ld.so.preload xuất hiện: critical kể cả lúc dpkg chạy.
	write(t, filepath.Join(etc, "ld.so.preload"), "/lib/x.so\n")
	ev, _ = g2.check(dpkgAt.Add(7 * time.Minute))
	if ev == nil || ev.Severity != "critical" {
		t.Fatalf("ld.so.preload phải critical: %+v", ev)
	}
}

// Nhóm hay tự ghi: thêm quyền ghi cho người khác là high (Windows không có quyền kiểu Unix: bỏ qua).
func TestFileGuardNoisyRisky(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("cần quyền kiểu Unix")
	}
	g, etc := testGuard(t)
	now := time.Now()
	g.check(now)
	if err := os.Chmod(filepath.Join(etc, "hosts"), 0o666); err != nil {
		t.Fatal(err)
	}
	ev, _ := g.check(now.Add(time.Minute))
	if ev == nil || ev.Severity != "high" || !strings.Contains(ev.Line, "quyền") {
		t.Fatalf("hosts thêm quyền ghi cho người khác phải high: %+v", ev)
	}
}

// Cập nhật agent đổi danh sách: mục bỏ (resolv.conf) không báo "bị xóa", mục mới thêm không báo "mới".
func TestFileGuardListChange(t *testing.T) {
	g, etc := testGuard(t)
	resolv := filepath.Join(etc, "resolv.conf")
	write(t, resolv, "nameserver 127.0.0.53\n")
	nm := filepath.Join(etc, "NetworkManager.conf")
	write(t, nm, "[main]\n")
	// File trạng thái kiểu bản đầu (chỉ có map, có resolv.conf, chưa có NetworkManager.conf).
	old := map[string]fileFP{}
	for _, p := range []string{filepath.Join(etc, "sudoers"), filepath.Join(etc, "hosts"), resolv} {
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		old[p] = fingerprint(p, fi)
	}
	b, _ := json.Marshal(old)
	must2(t, os.MkdirAll(filepath.Dir(g.state), 0o700))
	must2(t, os.WriteFile(g.state, b, 0o600))
	saved := fileGuardRootsV1
	fileGuardRootsV1 = []string{filepath.Join(etc, "sudoers"), filepath.Join(etc, "sudoers.d"),
		filepath.Join(etc, "systemd/system"), filepath.Join(etc, "hosts"), filepath.Join(etc, "ld.so.preload"), resolv}
	defer func() { fileGuardRootsV1 = saved }()
	g.paths = append(g.paths, guardPath{path: nm, noisy: true})

	now := time.Now()
	ev, _ := g.check(now)
	// sudoers.d và systemd/system có trong danh sách cũ nhưng mốc cũ thiếu: đó là thay đổi thật (mới) — nhưng mốc
	// giả ở đây chỉ chụp 3 file, nên chỉ kiểm resolv.conf và NetworkManager.conf không bị báo.
	if ev != nil && (strings.Contains(ev.Line, "resolv.conf") || strings.Contains(ev.Line, "NetworkManager.conf")) {
		t.Fatalf("đổi danh sách không được báo resolv.conf / mục mới: %q", ev.Line)
	}
	// Sau đó NetworkManager.conf đổi thật thì báo (low, nhóm hay tự ghi).
	write(t, nm, "[main]\ndns=none\n")
	ev, _ = g.check(now.Add(10 * time.Minute))
	if ev == nil || !strings.Contains(ev.Line, "NetworkManager.conf (đổi") {
		t.Fatalf("mục mới thêm vào danh sách đổi sau đó phải báo: %+v", ev)
	}
	st := guardState{}
	b, _ = os.ReadFile(g.state)
	if json.Unmarshal(b, &st) != nil || len(st.Roots) != len(g.paths) {
		t.Fatalf("file trạng thái phải ghi danh sách mới: %s", b)
	}
}

func must2(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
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

func TestFileGuardRisky(t *testing.T) {
	root := fileFP{Mode: 0o644}
	cases := []struct {
		name     string
		a        *fileFP
		b        fileFP
		anyOwner bool
		want     bool
	}{
		{"sửa nội dung", &root, fileFP{Mode: 0o644, Size: 9}, false, false},
		{"thêm quyền ghi cho người khác", &root, fileFP{Mode: 0o666}, false, true},
		{"file mới ghi được bởi nhóm", nil, fileFP{Mode: 0o664}, false, true},
		{"file mới bình thường", nil, fileFP{Mode: 0o644}, false, false},
		{"chủ thành user", &root, fileFP{Mode: 0o644, UID: 1000}, false, true},
		{"crontab của user", nil, fileFP{Mode: 0o600, UID: 1000}, true, false},
		{"file thành symlink", &root, fileFP{Mode: uint32(os.ModeSymlink | 0o777), Link: "/tmp/x"}, false, true},
		{"symlink bật dịch vụ mới", nil, fileFP{Mode: uint32(os.ModeSymlink | 0o777)}, false, false},
	}
	for _, c := range cases {
		if got := risky(c.a, c.b, c.anyOwner); got != c.want {
			t.Errorf("%s: %v, muốn %v", c.name, got, c.want)
		}
	}
}

func TestFileGuardLineLimit(t *testing.T) {
	g := &fileGuard{pending: map[string]fileChange{}}
	for i := range 500 {
		g.pending[filepath.Join("/etc/cron.d", strings.Repeat("x", 20)+string(rune('a'+i%26))+time.Duration(i).String())] = fileChange{what: "mới", sev: "low"}
	}
	ev := g.event(time.Now())
	if len(ev.Line) > fileGuardLine+64 || !strings.Contains(ev.Line, "mục khác") || ev.Count != 500 {
		t.Fatalf("dòng mô tả phải bị cắt gọn: %d byte, count %d", len(ev.Line), ev.Count)
	}
}

// Unit của snapd: high khi snapd không làm gì; low khi snapd vừa refresh (state.json vừa đổi).
func TestFileGuardSnap(t *testing.T) {
	g, etc := testGuard(t)
	sys := filepath.Join(etc, "systemd/system")
	g.snapRoot, g.snapFile = sys, []string{filepath.Join(filepath.Dir(etc), "state.json")}
	now := time.Now()
	g.check(now)

	// snapd không làm gì: snap service lạ xuất hiện → high.
	write(t, filepath.Join(sys, "snap.proxy.daemon.service"), "[Unit]\n")
	ev, _ := g.check(now.Add(time.Minute))
	if ev == nil || ev.Severity != "high" {
		t.Fatalf("snap service ngoài lúc refresh phải high: %+v", ev)
	}

	// snapd vừa refresh core18: unit mount + symlink .wants mới, revision cũ bị xóa → low.
	write(t, g.snapFile[0], "{}")
	at := now.Add(10 * time.Minute)
	must2(t, os.Chtimes(g.snapFile[0], at, at))
	write(t, filepath.Join(sys, "snap-core18-3267.mount"), "[Mount]\n")
	write(t, filepath.Join(sys, "multi-user.target.wants", "snap-core18-3267.mount"), "x")
	must2(t, os.Remove(filepath.Join(sys, "snap.proxy.daemon.service")))
	ev, _ = g.check(at.Add(time.Minute))
	if ev == nil || ev.Severity != "low" || !strings.Contains(ev.Line, "snap") || ev.Count != 3 {
		t.Fatalf("unit snap lúc snapd refresh phải low: %+v", ev)
	}
	for _, n := range []string{"snap-core18-3267.mount", "snap.x.y.timer", "snap.x.y.socket", "snap.x.y.service"} {
		if !snapUnit("/etc/systemd/system/" + n) {
			t.Errorf("%s là unit của snapd", n)
		}
	}
	for _, n := range []string{"snapd.service", "evil.service", "snap-x.service", "snap.x.conf"} {
		if snapUnit("/etc/systemd/system/" + n) {
			t.Errorf("%s không phải unit snap", n)
		}
	}
}

// Mức trần (bản chạy thật: medium): sự kiện không vượt trần, dòng mô tả vẫn ghi mức gốc.
func TestFileGuardMaxSev(t *testing.T) {
	g, etc := testGuard(t)
	g.maxSev = fileGuardMaxSev
	now := time.Now()
	g.check(now)
	write(t, filepath.Join(etc, "ld.so.preload"), "/lib/x.so\n")
	write(t, filepath.Join(etc, "sudoers.d", "evil"), "x\n")
	ev, _ := g.check(now.Add(time.Minute))
	if ev == nil || ev.Severity != fileGuardMaxSev || !strings.Contains(ev.Line, "[critical]") || !strings.Contains(ev.Line, "[high]") {
		t.Fatalf("phải hạ về trần %s, giữ ghi chú mức gốc: %+v", fileGuardMaxSev, ev)
	}
	if newFileGuard(t.TempDir()).maxSev != fileGuardMaxSev {
		t.Fatal("bản chạy thật phải dùng mức trần")
	}
}
