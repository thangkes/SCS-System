package watch

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/thangkes/SCS-System/common/protocol"
)

// Kiểm file hệ thống bị đổi (thay cho auditd khi máy chưa cài: không cần root trên từng máy).
//
// Mỗi nhịp kiểm (30 giây, cùng nhịp xem bộ rule) agent Lstat một danh sách file / thư mục cố định viết cứng ở đây
// (sudoers, sshd, tài khoản, cron, unit systemd, PAM, ld.so.preload…) và so với lần trước: thêm, xóa, đổi nội dung
// (kích thước / mtime), quyền, chủ, inode (bị thay bằng file khác), đích symlink, hoặc chỉ ctime đổi (thường là
// sửa rồi đặt mtime về như cũ). KHÔNG đọc nội dung file nào; liệt kê thư mục chỉ root đọc được (sudoers.d,
// crontab của user) là nhờ CAP_DAC_READ_SEARCH, chỉ lấy tên và thông tin file.
//
// Lần đầu (hoặc mất file trạng thái) chỉ ghi mốc, không báo. Đổi trùng lúc dpkg / apt vừa chạy thì báo mức low
// (có thể do cập nhật gói); không thì high; /etc/ld.so.preload xuất hiện / đổi luôn critical (cách rootkit nạp mã
// vào mọi tiến trình). Gom: tối đa một sự kiện mỗi fileGuardEvery, các thay đổi trong lúc chờ cộng dồn.
//
// Giới hạn: biết file đổi, không biết ai đổi; sửa rồi trả nguyên trạng giữa hai lần kiểm thì lọt; /home và
// /root bị sandbox chặn (ProtectHome) nên không kiểm được .ssh của người dùng / root.

// FileGuardRule: mã sự kiện gửi lên server (không cần có trong bộ rule).
const FileGuardRule = "SCS-AGENT-FILECHG-01"

const (
	fileGuardEvery  = 5 * time.Minute
	fileGuardMax    = 3000             // số mục tối đa mỗi lần chụp (thư mục bị nhồi file không làm phình bộ nhớ)
	fileGuardPkgWin = 15 * time.Minute // dpkg / apt chạy trong khoảng này: coi là có thể do cập nhật gói
	fileGuardLine   = 1500             // độ dài tối đa dòng mô tả gửi lên server
)

// guardPath: một file, hoặc thư mục (depth: số cấp con được liệt kê; 0 = chỉ chính nó).
type guardPath struct {
	path  string
	depth int
}

var fileGuardPaths = []guardPath{
	{"/etc/sudoers", 0}, {"/etc/sudoers.d", 1},
	{"/etc/ssh/sshd_config", 0}, {"/etc/ssh/sshd_config.d", 1},
	{"/etc/passwd", 0}, {"/etc/shadow", 0}, {"/etc/group", 0}, {"/etc/gshadow", 0},
	{"/etc/crontab", 0}, {"/etc/cron.d", 1}, {"/etc/cron.hourly", 1}, {"/etc/cron.daily", 1},
	{"/etc/cron.weekly", 1}, {"/etc/cron.monthly", 1}, {"/var/spool/cron/crontabs", 1},
	{"/etc/systemd/system", 2}, // unit, *.wants (symlink bật dịch vụ), *.d (drop-in override, gồm docker.service.d)
	{"/etc/systemd/user", 2},
	{"/etc/pam.d", 1}, {"/etc/security/pam_env.conf", 0},
	{"/etc/ld.so.preload", 0}, {"/etc/ld.so.conf.d", 1},
	{"/etc/rc.local", 0}, {"/etc/profile.d", 1}, {"/etc/xdg/autostart", 1},
	{"/etc/environment", 0}, {"/etc/bash.bashrc", 0}, {"/etc/profile", 0},
	{"/etc/apt/sources.list", 0}, {"/etc/apt/sources.list.d", 1}, {"/etc/apt/trusted.gpg.d", 1},
	{"/etc/hosts", 0}, {"/etc/resolv.conf", 0}, // resolv.conf thường là symlink: chỉ theo dõi đích, không theo nội dung
	{"/etc/docker/daemon.json", 0},
}

// fileGuardCritical: đổi / xuất hiện là critical bất kể dpkg.
var fileGuardCritical = []string{"/etc/ld.so.preload"}

// fileGuardPkg: file dpkg / apt ghi mỗi lần cài / cập nhật gói.
var fileGuardPkg = []string{"/var/log/dpkg.log", "/var/log/apt/history.log", "/var/lib/dpkg/status"}

// fileFP: dấu của một mục (không có nội dung file).
type fileFP struct {
	Mode  uint32 `json:"m"`
	UID   uint32 `json:"u"`
	GID   uint32 `json:"g"`
	Size  int64  `json:"s"`
	Ino   uint64 `json:"i,omitempty"`
	Mtime int64  `json:"t"`
	Ctime int64  `json:"c"`
	Link  string `json:"l,omitempty"` // đích symlink
}

type fileChange struct {
	what string // mô tả: "mới", "bị xóa", "đổi: nội dung, quyền…"
	pkg  bool   // trùng lúc dpkg / apt chạy
}

type fileGuard struct {
	paths    []guardPath
	critical []string
	pkgFiles []string
	state    string // file lưu mốc (thư mục scan của agent)

	base    map[string]fileFP
	loaded  bool
	pending map[string]fileChange
	lastAt  time.Time
	errAt   time.Time
}

func newFileGuard(scanDir string) *fileGuard {
	return &fileGuard{paths: fileGuardPaths, critical: fileGuardCritical, pkgFiles: fileGuardPkg,
		state: filepath.Join(scanDir, "files.json")}
}

func fingerprint(p string, fi os.FileInfo) fileFP {
	uid, gid, ino, ct, _ := fileMeta(fi)
	fp := fileFP{Mode: uint32(fi.Mode()), UID: uid, GID: gid, Size: fi.Size(), Ino: ino,
		Mtime: fi.ModTime().UnixNano(), Ctime: ct.UnixNano()}
	if fi.Mode()&os.ModeSymlink != 0 {
		fp.Link, _ = os.Readlink(p)
		fp.Size = 0
	}
	if fi.IsDir() {
		fp.Size, fp.Mtime, fp.Ctime = 0, 0, 0 // thư mục: thêm / xóa mục đã thấy qua từng mục; chỉ theo dõi quyền / chủ
	}
	return fp
}

// snapshot: chụp dấu mọi mục. Thư mục không liệt kê được thì bỏ qua (trả lỗi đầu tiên để ghi log).
func (g *fileGuard) snapshot() (map[string]fileFP, error) {
	out := map[string]fileFP{}
	var firstErr error
	var walk func(p string, depth int)
	walk = func(p string, depth int) {
		if len(out) >= fileGuardMax {
			return
		}
		fi, err := os.Lstat(p)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) && firstErr == nil {
				firstErr = err
			}
			return
		}
		out[p] = fingerprint(p, fi)
		if depth <= 0 || !fi.IsDir() {
			return
		}
		ents, err := os.ReadDir(p)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			return
		}
		for _, e := range ents {
			walk(filepath.Join(p, e.Name()), depth-1)
		}
	}
	for _, gp := range g.paths {
		walk(gp.path, gp.depth)
	}
	return out, firstErr
}

func describe(a, b fileFP) string {
	var parts []string
	if a.Ino != b.Ino && a.Ino != 0 {
		parts = append(parts, "bị thay bằng file khác")
	}
	if a.Size != b.Size || a.Mtime != b.Mtime {
		parts = append(parts, "nội dung")
	}
	if os.FileMode(a.Mode).Perm() != os.FileMode(b.Mode).Perm() || os.FileMode(a.Mode).Type() != os.FileMode(b.Mode).Type() {
		parts = append(parts, fmt.Sprintf("quyền %s → %s", os.FileMode(a.Mode), os.FileMode(b.Mode)))
	}
	if a.UID != b.UID || a.GID != b.GID {
		parts = append(parts, fmt.Sprintf("chủ %d:%d → %d:%d", a.UID, a.GID, b.UID, b.GID))
	}
	if a.Link != b.Link {
		parts = append(parts, "đích symlink → "+b.Link)
	}
	if len(parts) == 0 && a.Ctime != b.Ctime {
		parts = append(parts, "chỉ ctime đổi (có thể đã sửa rồi đặt lại giờ sửa)")
	}
	return strings.Join(parts, ", ")
}

func (g *fileGuard) pkgActive(now time.Time) bool {
	for _, p := range g.pkgFiles {
		if fi, err := os.Stat(p); err == nil && now.Sub(fi.ModTime()) < fileGuardPkgWin {
			return true
		}
	}
	return false
}

func (g *fileGuard) load() {
	g.loaded = true
	b, err := os.ReadFile(g.state)
	if err != nil {
		return
	}
	var m map[string]fileFP
	if json.Unmarshal(b, &m) == nil {
		g.base = m
	}
}

func (g *fileGuard) save() {
	b, err := json.Marshal(g.base)
	if err != nil || os.MkdirAll(filepath.Dir(g.state), 0o700) != nil {
		return
	}
	tmp := g.state + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, g.state)
	}
}

// check: chụp, so với mốc; đến lúc báo thì trả sự kiện. err: thư mục không đọc được (để ghi log, không chặn).
func (g *fileGuard) check(now time.Time) (*protocol.LogEvent, error) {
	if !g.loaded {
		g.load()
	}
	snap, err := g.snapshot()
	if g.base == nil { // lần đầu: chỉ ghi mốc
		g.base = snap
		g.save()
		return nil, err
	}
	var changed []string
	for p, b := range snap {
		a, had := g.base[p]
		switch {
		case !had:
			changed = append(changed, p+"\x00mới")
		case a != b:
			if d := describe(a, b); d != "" {
				changed = append(changed, p+"\x00đổi: "+d)
			}
		}
	}
	for p := range g.base {
		if _, ok := snap[p]; !ok {
			changed = append(changed, p+"\x00bị xóa")
		}
	}
	if len(changed) > 0 {
		pkg := g.pkgActive(now)
		if g.pending == nil {
			g.pending = map[string]fileChange{}
		}
		for _, c := range changed {
			p, what, _ := strings.Cut(c, "\x00")
			old, had := g.pending[p]
			g.pending[p] = fileChange{what: what, pkg: pkg && (!had || old.pkg)}
		}
		g.base = snap
		g.save()
	}
	if len(g.pending) == 0 || (!g.lastAt.IsZero() && now.Sub(g.lastAt) < fileGuardEvery) {
		return nil, err
	}
	ev := g.event(now)
	g.pending, g.lastAt = nil, now
	return ev, err
}

func (g *fileGuard) event(now time.Time) *protocol.LogEvent {
	paths := make([]string, 0, len(g.pending))
	sev, allPkg := "", true
	for p, c := range g.pending {
		paths = append(paths, p)
		if !c.pkg {
			allPkg = false
		}
		for _, cp := range g.critical {
			if p == cp && c.what != "bị xóa" {
				sev = "critical"
			}
		}
	}
	sort.Strings(paths)
	if sev == "" {
		sev = "high"
		if allPkg {
			sev = "low"
		}
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "file hệ thống thay đổi (%d)", len(paths))
	if allPkg {
		sb.WriteString(", trùng lúc cài / cập nhật gói (dpkg / apt)")
	}
	sb.WriteString(": ")
	for i, p := range paths {
		item := fmt.Sprintf("%s (%s)", p, g.pending[p].what)
		if i > 0 {
			item = "; " + item
		}
		if sb.Len()+len(item) > fileGuardLine {
			fmt.Fprintf(&sb, "; … và %d mục khác", len(paths)-i)
			break
		}
		sb.WriteString(item)
	}
	return &protocol.LogEvent{RuleID: FileGuardRule, Severity: sev, Source: "scs-agent:files", Time: now.UTC(),
		Count: len(paths), Line: sb.String()}
}
