package watch

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/thangkes/SCS-System/agent/internal/smart"
	"github.com/thangkes/SCS-System/common/protocol"
)

// Phát hiện máy tắt bất thường (bản 02/12/2026).
//
// Lúc mất điện / rút nguồn / treo cứng thì agent không gửi được gì (CPU dừng, siêu thị mất điện thì router cũng tắt).
// Nên agent báo SAU khi máy bật lại: so mã lần khởi động (/proc/sys/kernel/random/boot_id) với lần agent chạy trước,
// rồi đọc nhật ký của lần khởi động trước (journalctl -b -1; agent thuộc nhóm systemd-journal) để biết máy đã tắt thế nào:
//
//   - Không có dấu tắt đúng quy trình (journald "Journal stopped", "Reached target … Shutdown / Reboot / Power-Off",
//     logind "System is powering down / rebooting"): TẮT ĐỘT NGỘT — mất điện, rút nguồn, giữ nút nguồn, treo, kernel
//     panic, watchdog phần cứng, reboot ép (-f). Không đọc được nhật ký lần trước (journal không lưu trên đĩa) thì dựa
//     vào dấu "agent đã dừng đúng cách" agent tự ghi.
//   - Tắt đúng quy trình nhưng do bấm nút nguồn / Ctrl+Alt+Del / quá nhiệt: TÁC ĐỘNG KHÔNG ĐÚNG CÁCH.
//   - Tắt đúng quy trình khác (lệnh shutdown / reboot, lịch reboot hằng ngày): không báo.
//
// Cả hai loại báo mức high (người dùng chốt 02/12/2026), kèm thông tin thu thập lúc bật lại: lần cuối agent còn chạy,
// lúc máy bật lại, thời gian bị tắt, lần chạy trước kéo dài bao lâu, số lần trong 30 ngày, dấu hiệu trong nhật ký
// (kernel panic, treo, hết RAM, lỗi ổ, quá nhiệt), dòng nhật ký cuối, bộ đếm "tắt đột ngột" của SMART NVMe.
//
// Giới hạn: lần cài đầu / mất file trạng thái thì chỉ ghi mốc; máy tắt khi agent đang dừng tay vẫn được nhận ra nhờ
// nhật ký, nhưng nếu journal không lưu trên đĩa thì chỉ còn dấu của agent (agent dừng tay rồi mất điện thì lọt).

const (
	// UncleanRule: máy tắt không qua quy trình tắt máy.
	UncleanRule = "SCS-AGENT-UNCLEAN-01"
	// PowerKeyRule: tắt bằng nút nguồn / Ctrl+Alt+Del / quá nhiệt (có qua quy trình nhưng không đúng cách).
	PowerKeyRule = "SCS-AGENT-POWERKEY-01"

	bootGuardSev     = "high"
	bootAliveEvery   = time.Minute // ghi mốc "còn chạy" tối đa mỗi phút
	bootHistory      = 30 * 24 * time.Hour
	bootJournalLines = 400
	bootLineMax      = 1500
)

// bootState: lưu trong thư mục quét (agent ghi), đọc lại ở lần chạy sau.
type bootState struct {
	BootID  string      `json:"boot_id"`
	BootAt  time.Time   `json:"boot_at"`          // máy bật lúc
	AliveAt time.Time   `json:"alive_at"`         // lần cuối agent còn chạy (cập nhật mỗi phút)
	Clean   bool        `json:"clean"`            // agent dừng đúng cách (systemd dừng dịch vụ)
	Unsafe  *int64      `json:"unsafe,omitempty"` // tổng "tắt đột ngột" SMART NVMe lần ghi trước
	Events  []time.Time `json:"events,omitempty"` // các lần tắt bất thường trong 30 ngày
}

// Phần phụ thuộc hệ điều hành (test thay được).
var (
	readBootID = func() (string, error) {
		b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
		return strings.TrimSpace(string(b)), err
	}
	readUptime = func() (time.Duration, error) {
		b, err := os.ReadFile("/proc/uptime")
		if err != nil {
			return 0, err
		}
		var s float64
		if _, err := fmt.Sscanf(string(b), "%f", &s); err != nil {
			return 0, err
		}
		return time.Duration(s * float64(time.Second)), nil
	}
	// prevJournal: nhật ký lần khởi động trước (đuôi), "" + lỗi nếu không có.
	prevJournal = func(ctx context.Context) (string, error) {
		bin, err := exec.LookPath("journalctl")
		if err != nil {
			return "", err
		}
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, bin, "-b", "-1", "-q", "--no-pager", "-o", "short-iso",
			"-n", fmt.Sprint(bootJournalLines)).Output()
		if err != nil {
			return "", err
		}
		return string(out), nil
	}
	readUnsafe = func() *int64 {
		rep := smart.Load(smart.DefaultFile)
		if rep == nil || rep.Error != "" {
			return nil
		}
		var sum int64
		ok := false
		for _, d := range rep.Disks {
			if d.UnsafeShutdowns != nil {
				sum += *d.UnsafeShutdowns
				ok = true
			}
		}
		if !ok {
			return nil
		}
		return &sum
	}
)

// Dấu hiệu trong nhật ký lần trước (chữ thường).
var (
	cleanMarks = []string{"journal stopped", "reached target shutdown.target", "reached target system shutdown",
		"reached target reboot.target", "reached target system reboot", "reached target poweroff.target",
		"reached target system power off", "system is powering down", "system is rebooting", "system is halting"}
	// cách tắt không đúng (dù có qua quy trình). Chỉ dùng câu logind / systemd lúc tắt: KHÔNG dùng "power button"
	// (kernel in "input: Power Button" mỗi lần khởi động) — sẽ báo nhầm mọi lần reboot.
	improperMarks = [][2]string{
		{"power key pressed", "bấm nút nguồn"},
		{"ctrl-alt-del", "Ctrl+Alt+Del"},
		{"critical temperature", "quá nhiệt"},
		{"thermal shutdown", "quá nhiệt"},
	}
	// dấu hiệu sự cố trước khi tắt
	troubleMarks = [][2]string{
		{"kernel panic", "kernel panic"},
		{"hard lockup", "treo CPU (hard lockup)"},
		{"soft lockup", "treo CPU (soft lockup)"},
		{"hung_task", "tác vụ bị treo"},
		{"out of memory", "hết RAM (OOM)"},
		{"i/o error", "lỗi I/O ổ đĩa"},
		{"remounting filesystem read-only", "phân vùng chuyển chỉ đọc"},
		{"hardware error", "lỗi phần cứng (MCE)"}, // không dùng "mce:" — kernel in "mce: CPU supports…" mỗi lần khởi động
		{"under-voltage", "sụt áp"},
	}
)

type bootGuard struct {
	path  string
	st    bootState
	saved time.Time
}

func newBootGuard(dir string) *bootGuard { return &bootGuard{path: filepath.Join(dir, "boot.json")} }

func (g *bootGuard) load() (bootState, bool) {
	var st bootState
	b, err := os.ReadFile(g.path)
	if err != nil || json.Unmarshal(b, &st) != nil || st.BootID == "" {
		return st, false
	}
	return st, true
}

func (g *bootGuard) save() {
	b, err := json.Marshal(g.st)
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(g.path), 0o700)
	tmp := g.path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, g.path)
	}
}

// start: gọi một lần khi agent chạy. Trả sự kiện nếu lần khởi động trước kết thúc bất thường.
func (g *bootGuard) start(ctx context.Context, now time.Time) (*protocol.LogEvent, error) {
	id, err := readBootID()
	if err != nil || id == "" {
		return nil, fmt.Errorf("không đọc được boot_id: %w", err)
	}
	bootAt := now
	if up, err := readUptime(); err == nil {
		bootAt = now.Add(-up)
	}
	prev, had := g.load()
	g.st = bootState{BootID: id, BootAt: bootAt, AliveAt: now, Unsafe: readUnsafe()}
	if had {
		g.st.Events = prev.Events
	}
	var ev *protocol.LogEvent
	if had && prev.BootID != id { // máy đã khởi động lại kể từ lần agent chạy trước
		journal, jerr := prevJournal(ctx)
		ev = classify(prev, g.st, journal, jerr == nil && strings.TrimSpace(journal) != "", now)
		if ev != nil {
			g.st.Events = append(g.st.Events, now)
			ev.Line = withHistory(ev.Line, g.st.Events, now)
		}
	}
	g.st.Events = recent(g.st.Events, now)
	g.save()
	g.saved = now
	return ev, nil
}

// alive: ghi mốc còn chạy (tối đa mỗi bootAliveEvery).
func (g *bootGuard) alive(now time.Time) {
	if g.st.BootID == "" || now.Sub(g.saved) < bootAliveEvery {
		return
	}
	g.st.AliveAt = now
	g.st.Clean = false
	g.save()
	g.saved = now
}

// stop: agent dừng đúng cách (systemd dừng dịch vụ lúc tắt máy / cập nhật).
func (g *bootGuard) stop(now time.Time) {
	if g.st.BootID == "" {
		return
	}
	g.st.AliveAt = now
	g.st.Clean = true
	g.save()
}

func recent(ts []time.Time, now time.Time) []time.Time {
	out := ts[:0:0]
	for _, t := range ts {
		if now.Sub(t) <= bootHistory {
			out = append(out, t)
		}
	}
	return out
}

func withHistory(line string, events []time.Time, now time.Time) string {
	n := len(recent(events, now))
	if n > 1 {
		line += fmt.Sprintf(" Lần thứ %d trong 30 ngày.", n)
	}
	return line
}

// classify: quyết định từ trạng thái lần trước + nhật ký lần khởi động trước. nil = tắt đúng quy trình, không báo.
func classify(prev, cur bootState, journal string, journalOK bool, now time.Time) *protocol.LogEvent {
	low := strings.ToLower(journal)
	clean := prev.Clean
	if journalOK {
		clean = containsAny(low, cleanMarks)
	}
	var improper []string
	if journalOK {
		improper = found(low, improperMarks)
	}
	if clean && len(improper) == 0 {
		return nil
	}
	rule, what := UncleanRule, "Máy tắt đột ngột (không qua quy trình tắt máy: mất điện, rút nguồn, giữ nút nguồn, treo / kernel panic, reboot ép)."
	if clean {
		rule, what = PowerKeyRule, fmt.Sprintf("Máy bị tắt không đúng cách (%s).", strings.Join(improper, ", "))
	}
	var b strings.Builder
	b.WriteString(what)
	tf := func(t time.Time) string { return t.Local().Format("15:04:05 02/01/2006") }
	if !prev.AliveAt.IsZero() {
		fmt.Fprintf(&b, " Agent còn chạy lúc %s, máy bật lại lúc %s", tf(prev.AliveAt), tf(cur.BootAt))
		if d := cur.BootAt.Sub(prev.AliveAt); d > 0 {
			fmt.Fprintf(&b, " (tắt khoảng %s)", humanDur(d))
		}
		b.WriteString(".")
	}
	if !prev.BootAt.IsZero() && prev.AliveAt.After(prev.BootAt) {
		fmt.Fprintf(&b, " Lần chạy trước kéo dài %s.", humanDur(prev.AliveAt.Sub(prev.BootAt)))
	}
	if journalOK {
		if t := found(low, troubleMarks); len(t) > 0 {
			fmt.Fprintf(&b, " Dấu hiệu trong nhật ký trước khi tắt: %s.", strings.Join(t, ", "))
		}
		if last := lastLine(journal); last != "" {
			fmt.Fprintf(&b, " Dòng nhật ký cuối: %s", clip(last, 200))
		}
	} else {
		b.WriteString(" Không đọc được nhật ký lần chạy trước (journal không lưu trên đĩa?): dựa vào dấu dừng của agent.")
	}
	if cur.Unsafe != nil {
		fmt.Fprintf(&b, " SMART NVMe: %d lần tắt đột ngột", *cur.Unsafe)
		if prev.Unsafe != nil && *cur.Unsafe > *prev.Unsafe {
			fmt.Fprintf(&b, " (+%d)", *cur.Unsafe-*prev.Unsafe)
		}
		b.WriteString(".")
	}
	return &protocol.LogEvent{RuleID: rule, Severity: bootGuardSev, Source: "scs-agent", Time: now.UTC(), Count: 1,
		Line: clip(b.String(), bootLineMax)}
}

func containsAny(s string, subs []string) bool {
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}

// found: nhãn (không trùng) của các dấu hiệu có trong s.
func found(s string, marks [][2]string) []string {
	var out []string
	for _, m := range marks {
		if strings.Contains(s, m[0]) && !contains(out, m[1]) {
			out = append(out, m[1])
		}
	}
	return out
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if l := strings.TrimSpace(lines[i]); l != "" && !strings.HasPrefix(l, "--") {
			return l
		}
	}
	return ""
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

func humanDur(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d giây", int(d/time.Second))
	case d < time.Hour:
		return fmt.Sprintf("%d phút", int(d/time.Minute))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d giờ %d phút", int(d/time.Hour), int(d%time.Hour/time.Minute))
	default:
		return fmt.Sprintf("%d ngày", int(d/(24*time.Hour)))
	}
}
