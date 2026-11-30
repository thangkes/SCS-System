package watch

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/thangkes/SCS-System/common/protocol"
)

// Kiểm file hệ thống bị đổi (thay cho auditd khi máy chưa cài: không cần root trên từng máy).
//
// Mỗi nhịp kiểm (30 giây, cùng nhịp xem bộ rule) agent Lstat một danh sách file / thư mục cố định viết cứng ở đây
// và so với lần trước: thêm, xóa, đổi nội dung (kích thước / mtime), quyền, chủ, inode (bị thay bằng file khác),
// đích symlink, hoặc chỉ ctime đổi (thường là sửa rồi đặt mtime về như cũ). KHÔNG đọc nội dung file nào; liệt kê
// thư mục chỉ root đọc được (sudoers.d, crontab của user) là nhờ CAP_DAC_READ_SEARCH, chỉ lấy tên và thông tin file.
//
// Hai nhóm (bản 30/11/2026, sau khi máy thật báo nhầm vì NetworkManager ghi lại resolv.conf mỗi lần mạng đổi):
//
//   - Nhóm NGHIÊM (sudoers, sshd, tài khoản, PAM, ld.so.conf.d, rc.local, docker daemon.json): tool công ty ít đụng,
//     đổi là đáng báo — high; low nếu dpkg / apt / unattended-upgrades vừa chạy trong 15 phút (cập nhật gói).
//   - Nhóm HAY TỰ GHI (hosts, apt, cron, unit systemd, profile / environment / bashrc, autostart, NetworkManager):
//     hệ thống và tool công ty ghi thường xuyên — mặc định low (chỉ ghi dòng thời gian, không mở cảnh báo); high khi
//     thay đổi có dấu hiệu nguy hiểm: thêm quyền ghi cho nhóm / người khác, chủ không phải root (trừ crontab của
//     user), đổi giữa symlink và file.
//   - Unit do snapd quản lý trong /etc/systemd/system (snap-*.mount, snap.*.service / .timer / .socket, kể cả
//     symlink trong *.wants): snapd tự tạo / xóa khi refresh snap vài lần mỗi tuần — low nếu snapd vừa làm việc
//     trong 15 phút (state.json / thư mục snaps vừa đổi), không thì high (snap service lạ cài ngoài lúc refresh).
//   - /etc/ld.so.preload xuất hiện / đổi: luôn critical (cách rootkit nạp mã vào mọi tiến trình).
//
// Lần đầu (hoặc mất file trạng thái) chỉ ghi mốc, không báo. Danh sách đổi giữa hai bản agent: mục bỏ đi thì quên,
// mục mới thêm thì ghi mốc lặng lẽ (không báo "mới" hàng loạt khi cập nhật agent). Gom: tối đa một sự kiện mỗi
// fileGuardEvery, các thay đổi trong lúc chờ cộng dồn.
//
// Giới hạn: biết file đổi, không biết ai đổi; sửa rồi trả nguyên trạng giữa hai lần kiểm thì lọt; /home và
// /root bị sandbox chặn (ProtectHome) nên không kiểm được .ssh của người dùng / root; nhóm hay tự ghi chỉ báo high
// theo dấu hiệu quyền / chủ — sửa nội dung giữ nguyên quyền (thêm dòng cron, thêm repo apt…) chỉ là low.

// FileGuardRule: mã sự kiện gửi lên server (không cần có trong bộ rule).
const FileGuardRule = "SCS-AGENT-FILECHG-01"

const (
	fileGuardEvery  = 5 * time.Minute
	fileGuardMax    = 3000             // số mục tối đa mỗi lần chụp (thư mục bị nhồi file không làm phình bộ nhớ)
	fileGuardPkgWin = 15 * time.Minute // dpkg / apt chạy trong khoảng này: coi là có thể do cập nhật gói
	fileGuardLine   = 1500             // độ dài tối đa dòng mô tả gửi lên server

	// fileGuardMaxSev: mức trần của sự kiện gửi lên (30/11/2026, người dùng chốt medium khi đang chỉnh báo nhầm:
	// medium chỉ ghi dòng thời gian của máy, không mở cảnh báo). Phân loại bên trong giữ nguyên và vẫn ghi trong
	// dòng mô tả ([high] / [critical]); nâng lại chỉ cần đổi hằng này.
	fileGuardMaxSev = "medium"
)

// guardPath: một file, hoặc thư mục (depth: số cấp con được liệt kê; 0 = chỉ chính nó).
// noisy: nhóm hay tự ghi. anyOwner: chủ không phải root là bình thường (crontab của user).
type guardPath struct {
	path     string
	depth    int
	noisy    bool
	anyOwner bool
}

var fileGuardPaths = []guardPath{
	// Nhóm nghiêm.
	{path: "/etc/sudoers"}, {path: "/etc/sudoers.d", depth: 1},
	{path: "/etc/ssh/sshd_config"}, {path: "/etc/ssh/sshd_config.d", depth: 1},
	{path: "/etc/passwd"}, {path: "/etc/shadow"}, {path: "/etc/group"}, {path: "/etc/gshadow"},
	{path: "/etc/pam.d", depth: 1}, {path: "/etc/security/pam_env.conf"},
	{path: "/etc/ld.so.preload"}, {path: "/etc/ld.so.conf.d", depth: 1},
	{path: "/etc/rc.local"}, {path: "/etc/docker/daemon.json"},
	// Nhóm hay tự ghi.
	{path: "/etc/crontab", noisy: true}, {path: "/etc/cron.d", depth: 1, noisy: true},
	{path: "/etc/cron.hourly", depth: 1, noisy: true}, {path: "/etc/cron.daily", depth: 1, noisy: true},
	{path: "/etc/cron.weekly", depth: 1, noisy: true}, {path: "/etc/cron.monthly", depth: 1, noisy: true},
	{path: "/var/spool/cron/crontabs", depth: 1, noisy: true, anyOwner: true},
	// unit, *.wants (symlink bật dịch vụ), *.d (drop-in override, gồm docker.service.d)
	{path: "/etc/systemd/system", depth: 2, noisy: true}, {path: "/etc/systemd/user", depth: 2, noisy: true},
	{path: "/etc/profile.d", depth: 1, noisy: true}, {path: "/etc/profile", noisy: true},
	{path: "/etc/environment", noisy: true}, {path: "/etc/bash.bashrc", noisy: true},
	{path: "/etc/xdg/autostart", depth: 1, noisy: true},
	{path: "/etc/apt/sources.list", noisy: true}, {path: "/etc/apt/sources.list.d", depth: 1, noisy: true},
	{path: "/etc/apt/trusted.gpg.d", depth: 1, noisy: true},
	{path: "/etc/hosts", noisy: true},
	// Cấu hình NetworkManager (đổi DNS): không theo dõi system-connections/ (NM ghi khi đổi Wi-Fi) và
	// /etc/resolv.conf (NM ghi lại mỗi lần mạng đổi, kể cả khi nội dung giữ nguyên).
	{path: "/etc/NetworkManager/NetworkManager.conf", noisy: true},
	{path: "/etc/NetworkManager/conf.d", depth: 1, noisy: true},
}

// fileGuardRootsV1: danh sách của bản đầu (52357a8), file trạng thái bản đó chưa ghi danh sách: dùng để biết mục
// nào là mới thêm (ghi mốc lặng lẽ) và mục nào đã bỏ (quên, không báo "bị xóa").
var fileGuardRootsV1 = []string{"/etc/sudoers", "/etc/sudoers.d", "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d",
	"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/crontab", "/etc/cron.d", "/etc/cron.hourly",
	"/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron/crontabs", "/etc/systemd/system",
	"/etc/systemd/user", "/etc/pam.d", "/etc/security/pam_env.conf", "/etc/ld.so.preload", "/etc/ld.so.conf.d",
	"/etc/rc.local", "/etc/profile.d", "/etc/xdg/autostart", "/etc/environment", "/etc/bash.bashrc", "/etc/profile",
	"/etc/apt/sources.list", "/etc/apt/sources.list.d", "/etc/apt/trusted.gpg.d", "/etc/hosts", "/etc/resolv.conf",
	"/etc/docker/daemon.json"}

// fileGuardCritical: đổi / xuất hiện là critical bất kể dpkg.
var fileGuardCritical = []string{"/etc/ld.so.preload"}

// fileGuardPkg: file dpkg / apt / unattended-upgrades ghi mỗi lần cài / cập nhật gói.
var fileGuardPkg = []string{"/var/log/dpkg.log", "/var/log/apt/history.log", "/var/log/apt/term.log",
	"/var/lib/dpkg/status", "/var/log/unattended-upgrades/unattended-upgrades.log"}

// fileGuardSnap: file snapd ghi mỗi lần refresh / cài / gỡ snap (chỉ stat, không đọc).
var fileGuardSnap = []string{"/var/lib/snapd/state.json", "/var/lib/snapd/snaps"}

// snapUnit: tên unit do snapd tạo (snap-<tên>-<rev>.mount, snap.<tên>.<app>.service / .timer / .socket).
func snapUnit(p string) bool {
	n := filepath.Base(p)
	if strings.HasPrefix(n, "snap-") && strings.HasSuffix(n, ".mount") {
		return true
	}
	if !strings.HasPrefix(n, "snap.") {
		return false
	}
	return strings.HasSuffix(n, ".service") || strings.HasSuffix(n, ".timer") || strings.HasSuffix(n, ".socket")
}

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

// guardState: file trạng thái (scan/files.json). Bản đầu ghi thẳng map đường dẫn → dấu (không có Roots).
type guardState struct {
	Roots []string          `json:"roots"`
	Files map[string]fileFP `json:"files"`
}

type fileChange struct {
	what string // mô tả: "mới", "bị xóa", "đổi: nội dung, quyền…"
	sev  string // low / high / critical
	pkg  bool   // hạ low vì trùng lúc cập nhật gói
}

type fileGuard struct {
	paths    []guardPath
	critical []string
	pkgFiles []string
	snapRoot string   // thư mục unit systemd có unit của snapd
	snapFile []string // file snapd ghi khi refresh
	maxSev   string   // mức trần của sự kiện ("" = không giới hạn)
	state    string   // file lưu mốc (thư mục scan của agent)

	base    map[string]fileFP
	roots   []string // danh sách đang ghi mốc trong base
	loaded  bool
	pending map[string]fileChange
	lastAt  time.Time
	errAt   time.Time
}

func newFileGuard(scanDir string) *fileGuard {
	return &fileGuard{paths: fileGuardPaths, critical: fileGuardCritical, pkgFiles: fileGuardPkg,
		snapRoot: "/etc/systemd/system", snapFile: fileGuardSnap, maxSev: fileGuardMaxSev,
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

func (g *fileGuard) rootPaths() []string {
	out := make([]string, len(g.paths))
	for i, gp := range g.paths {
		out[i] = gp.path
	}
	return out
}

// under: p nằm trong (hoặc là) mục root.
func under(p, root string) bool {
	return p == root || strings.HasPrefix(p, root+string(filepath.Separator))
}

// spec: mục trong danh sách chứa p (mục dài nhất khớp).
func (g *fileGuard) spec(p string) (guardPath, bool) {
	var best guardPath
	ok := false
	for _, gp := range g.paths {
		if under(p, gp.path) && (!ok || len(gp.path) > len(best.path)) {
			best, ok = gp, true
		}
	}
	return best, ok
}

// snapshot: chụp dấu mọi mục trong roots. Thư mục không liệt kê được thì bỏ qua (trả lỗi đầu tiên để ghi log).
func (g *fileGuard) snapshot(roots []guardPath) (map[string]fileFP, error) {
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
	for _, gp := range roots {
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

// risky: dấu hiệu nguy hiểm của một mục ở nhóm hay tự ghi (a = trước, nil nếu mục mới; b = sau).
func risky(a *fileFP, b fileFP, anyOwner bool) bool {
	m := os.FileMode(b.Mode)
	if m&os.ModeSymlink == 0 && m.Perm()&0o022 != 0 && (a == nil || os.FileMode(a.Mode).Perm()&0o022 == 0) {
		return true // nhóm / người khác ghi được (mới thêm quyền)
	}
	if !anyOwner && b.UID != 0 && (a == nil || a.UID == 0) {
		return true // chủ không còn là root
	}
	if a != nil && (os.FileMode(a.Mode)&os.ModeSymlink != 0) != (m&os.ModeSymlink != 0) {
		return true // symlink ↔ file
	}
	return false
}

func (g *fileGuard) pkgActive(now time.Time) bool { return recentlyWritten(g.pkgFiles, now) }

func (g *fileGuard) snapActive(now time.Time) bool { return recentlyWritten(g.snapFile, now) }

// recentlyWritten: một trong các file / thư mục vừa đổi trong fileGuardPkgWin.
func recentlyWritten(files []string, now time.Time) bool {
	for _, p := range files {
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
	var st guardState
	if json.Unmarshal(b, &st) == nil && st.Files != nil {
		g.base, g.roots = st.Files, st.Roots
		return
	}
	var m map[string]fileFP // bản đầu: chỉ có map
	if json.Unmarshal(b, &m) == nil {
		g.base, g.roots = m, fileGuardRootsV1
	}
}

func (g *fileGuard) save() {
	b, err := json.Marshal(guardState{Roots: g.roots, Files: g.base})
	if err != nil || os.MkdirAll(filepath.Dir(g.state), 0o700) != nil {
		return
	}
	tmp := g.state + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, g.state)
	}
}

// adopt: đồng bộ mốc với danh sách hiện tại — quên mục đã bỏ, ghi mốc lặng lẽ mục mới thêm.
func (g *fileGuard) adopt(snap map[string]fileFP) bool {
	cur := g.rootPaths()
	if slices.Equal(g.roots, cur) {
		return false
	}
	for p := range g.base {
		keep := false
		for _, r := range cur {
			if under(p, r) && slices.Contains(g.roots, r) {
				keep = true
				break
			}
		}
		if !keep {
			delete(g.base, p)
		}
	}
	for p, fp := range snap {
		for _, r := range cur {
			if under(p, r) && !slices.Contains(g.roots, r) {
				g.base[p] = fp
				break
			}
		}
	}
	g.roots = cur
	return true
}

// check: chụp, so với mốc; đến lúc báo thì trả sự kiện. err: thư mục không đọc được (để ghi log, không chặn).
func (g *fileGuard) check(now time.Time) (*protocol.LogEvent, error) {
	if !g.loaded {
		g.load()
	}
	snap, err := g.snapshot(g.paths)
	if g.base == nil { // lần đầu: chỉ ghi mốc
		g.base, g.roots = snap, g.rootPaths()
		g.save()
		return nil, err
	}
	adopted := g.adopt(snap)
	type diff struct {
		p, what string
		a       *fileFP
		b       fileFP
		gone    bool
	}
	var changed []diff
	for p, b := range snap {
		a, had := g.base[p]
		switch {
		case !had:
			changed = append(changed, diff{p: p, what: "mới", b: b})
		case a != b:
			if d := describe(a, b); d != "" {
				changed = append(changed, diff{p: p, what: "đổi: " + d, a: &a, b: b})
			}
		}
	}
	for p, a := range g.base {
		if _, ok := snap[p]; !ok {
			changed = append(changed, diff{p: p, what: "bị xóa", a: &a, gone: true})
		}
	}
	if len(changed) > 0 {
		pkg, snap := g.pkgActive(now), g.snapActive(now)
		if g.pending == nil {
			g.pending = map[string]fileChange{}
		}
		for _, c := range changed {
			sp, _ := g.spec(c.p)
			fc := fileChange{what: c.what}
			switch {
			case slices.Contains(g.critical, c.p) && !c.gone:
				fc.sev = "critical"
			case g.snapRoot != "" && under(c.p, g.snapRoot) && snapUnit(c.p):
				fc.sev = "high"
				if snap {
					fc.sev, fc.pkg = "low", true
				}
			case sp.noisy:
				fc.sev = "low"
				if !c.gone && risky(c.a, c.b, sp.anyOwner) {
					fc.sev = "high"
				}
			case pkg:
				fc.sev, fc.pkg = "low", true
			default:
				fc.sev = "high"
			}
			if old, had := g.pending[c.p]; had && sevRank(old.sev) > sevRank(fc.sev) {
				fc.sev, fc.pkg = old.sev, old.pkg // giữ mức cao nhất đã thấy trong lúc gom
			}
			g.pending[c.p] = fc
		}
	}
	if len(changed) > 0 || adopted {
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
	sev, anyPkg := "low", false
	for p, c := range g.pending {
		paths = append(paths, p)
		if sevRank(c.sev) > sevRank(sev) {
			sev = c.sev
		}
		anyPkg = anyPkg || c.pkg
	}
	// Mục mức cao lên đầu, cùng mức thì theo tên.
	sort.Slice(paths, func(i, j int) bool {
		ri, rj := sevRank(g.pending[paths[i]].sev), sevRank(g.pending[paths[j]].sev)
		if ri != rj {
			return ri > rj
		}
		return paths[i] < paths[j]
	})
	var sb strings.Builder
	fmt.Fprintf(&sb, "file hệ thống thay đổi (%d)", len(paths))
	if anyPkg {
		sb.WriteString(", có mục trùng lúc cài / cập nhật gói (dpkg / apt / snap)")
	}
	sb.WriteString(": ")
	for i, p := range paths {
		c := g.pending[p]
		item := fmt.Sprintf("%s (%s)", p, c.what)
		if sevRank(c.sev) >= sevRank("high") && (sev != "low" || g.maxSev != "") {
			item = "[" + c.sev + "] " + item
		}
		if i > 0 {
			item = "; " + item
		}
		if sb.Len()+len(item) > fileGuardLine {
			fmt.Fprintf(&sb, "; … và %d mục khác", len(paths)-i)
			break
		}
		sb.WriteString(item)
	}
	if g.maxSev != "" && sevRank(sev) > sevRank(g.maxSev) {
		sev = g.maxSev
	}
	return &protocol.LogEvent{RuleID: FileGuardRule, Severity: sev, Source: "scs-agent:files", Time: now.UTC(),
		Count: len(paths), Line: sb.String()}
}
