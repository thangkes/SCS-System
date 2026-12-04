package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thangkes/SCS-System/server/internal/auth"
	"github.com/thangkes/SCS-System/server/internal/httpx"
	"github.com/thangkes/SCS-System/server/internal/rulestore"
)

// Độ trễ (bản 1.11): cổng agent ghi sự kiện / heartbeat thì "đánh thức" luồng ngay (nudgeLive, cùng tiến trình),
// không chờ nhịp hỏi DB. Trạng thái đổi (cảnh báo mở / nâng lên critical / đóng, mất liên lạc, máy chờ duyệt, rule
// cần ký) đẩy ngay; chỉ số đếm của cảnh báo đang mở tăng thì gom, đẩy tối đa mỗi liveCoalesce. Nhịp hỏi DB giữ
// làm dự phòng (cổng agent và web chạy hai tiến trình).
//
// Thông báo tức thời trên web quản trị (không dùng dịch vụ ngoài): trình duyệt mở một luồng
// Server-Sent Events (GET /admin/v1/stream, cùng cổng 7222, cùng phiên đăng nhập). Một tiến trình
// chung hỏi DB vài giây một lần — chỉ khi có trình duyệt đang mở — và đẩy "pulse" xuống mọi trình
// duyệt khi số liệu đổi: số cảnh báo, máy chờ duyệt, mất liên lạc, bộ rule cần ký, các cảnh báo vừa
// mở / vừa cập nhật. Hỏi DB thay vì móc vào từng chỗ ghi nên đúng cả khi cổng agent và web chạy hai
// tiến trình.

const (
	liveEvery     = 3 * time.Second  // nhịp hỏi DB khi có người xem
	liveRulesEach = 5                // đếm bộ rule cần ký mỗi 5 nhịp (đọc thư mục)
	livePing      = 25 * time.Second // dòng giữ kết nối (proxy, NAT không cắt)
	liveRecheck   = 30 * time.Second // kiểm lại phiên đăng nhập (đăng xuất / thu hồi thì ngắt)
	liveMaxSubs   = 64               // số trình duyệt mở luồng cùng lúc tối đa
	liveWrite     = 15 * time.Second // hạn ghi mỗi lần đẩy (máy xem quá chậm thì ngắt)
	liveCoalesce  = time.Minute      // chỉ số đếm đổi (trạng thái không đổi): đẩy tối đa mỗi phút
	// liveMinGap: hai lần hỏi DB cách nhau ít nhất bấy lâu (từ 04/12/2026). Trước đó mỗi heartbeat / lô sự kiện
	// "đánh thức" luồng hỏi DB ngay: 5.700 máy ≈ 5 lần / giây, 25.000 máy ≈ 24 lần / giây, chỉ cần một người mở web là
	// CPU server gấp đôi. Nay tối đa 1 lần / giây bất kể số máy; độ trễ thấy sự cố trên web vẫn dưới 2 giây.
	liveMinGap = time.Second
	// liveTopicEvery: dữ liệu trang Thiết bị LAN / Sức khỏe máy đổi (cảnh báo không đổi): đẩy tối đa mỗi 10 giây.
	liveTopicEvery = 10 * time.Second
)

// lanDataAt: lần dữ liệu Thiết bị LAN đổi gần nhất luồng thông báo thấy (bỏ bộ đệm trang LAN khi mới hơn).
var lanDataAt atomic.Int64

// liveCur: nơi phát đang chạy trong tiến trình (nudgeLive đánh thức nó). nil = không có web quản trị.
var liveCur atomic.Pointer[Live]

// nudgeLive: cổng agent vừa ghi dữ liệu — luồng thông báo hỏi DB ngay (chỉ khi có trình duyệt đang mở).
func nudgeLive() {
	if l := liveCur.Load(); l != nil {
		select {
		case l.wake <- struct{}{}:
		default:
		}
	}
}

// LivePulse: gói đẩy xuống trình duyệt.
type LivePulse struct {
	Pulse
	RulesPending int       `json:"rules_pending"`
	At           time.Time `json:"at"`
}

// Live: nơi phát thông báo tức thời. Tạo bằng NewLive, chạy Run trong suốt đời tiến trình.
type Live struct {
	d      Deps
	mu     sync.Mutex
	subs   map[chan []byte]struct{}
	last   []byte // gói gần nhất (gửi ngay cho trình duyệt mới mở)
	since  time.Time
	sig    string
	state  string    // dấu trạng thái (không tính số đếm) lần đẩy gần nhất
	topic  string    // dấu dữ liệu trang LAN / sức khỏe lần đẩy gần nhất
	pushed time.Time // lần đẩy gần nhất
	rules  int
	tick   int
	wake   chan struct{}
	done   chan struct{}
	closed bool
}

// NewLive tạo nơi phát thông báo. d.Registry nil thì luồng chỉ gửi dòng giữ kết nối.
func NewLive(d Deps) *Live {
	l := &Live{d: d, subs: map[chan []byte]struct{}{}, since: time.Now(), wake: make(chan struct{}, 1),
		done: make(chan struct{})}
	liveCur.Store(l)
	return l
}

// Run hỏi số liệu định kỳ tới khi ctx kết thúc; lúc đó đóng mọi luồng đang mở (tắt server không phải
// chờ trình duyệt).
func (l *Live) Run(ctx context.Context) error {
	t := time.NewTicker(liveEvery)
	defer t.Stop()
	var last time.Time
	defer func() {
		l.mu.Lock()
		l.closed = true
		close(l.done)
		l.mu.Unlock()
	}()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		case <-l.wake: // trình duyệt đầu tiên vừa mở: hỏi ngay
		}
		l.mu.Lock()
		n := len(l.subs)
		l.mu.Unlock()
		if n == 0 {
			continue
		}
		// Gom các lần đánh thức dồn dập: chờ đủ liveMinGap kể từ lần hỏi trước; đánh thức đến trong lúc chờ đã
		// được lần hỏi này bao luôn (dữ liệu đã ghi trước khi đánh thức).
		if wait := liveMinGap - time.Since(last); wait > 0 {
			tm := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				tm.Stop()
				return nil
			case <-tm.C:
			}
			select {
			case <-l.wake:
			default:
			}
		}
		last = time.Now()
		l.poll(ctx)
	}
}

func (l *Live) poll(ctx context.Context) {
	if l.d.Registry == nil {
		return
	}
	qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	p, err := l.d.Registry.Pulse(qctx, l.since)
	if err != nil {
		if ctx.Err() == nil {
			l.d.Log.Warn("thông báo tức thời: không đọc được số liệu", "err", err)
		}
		return
	}
	if l.tick%liveRulesEach == 0 && l.d.Rules != nil {
		if list, err := l.d.Rules.List(); err == nil {
			n := 0
			for _, e := range list {
				if e.Status == rulestore.StatusUnsigned || e.Status == rulestore.StatusStale {
					n++
				}
			}
			l.rules = n
		}
	}
	l.tick++
	state := fmt.Sprintf("%d/%d/%d/%d/%d/%d/%s/%s/%s", p.OpenAlerts, p.Serious, p.Critical, p.Offline, p.Pending, l.rules,
		p.LastOpen.UTC().Format(time.RFC3339Nano), p.LastAck.UTC().Format(time.RFC3339Nano),
		p.HandlingAt.UTC().Format(time.RFC3339Nano))
	sig := state + "/" + p.LastChange.UTC().Format(time.RFC3339Nano)
	topic := p.LANAt.UTC().Format(time.RFC3339Nano) + "/" + p.HealthAt.UTC().Format(time.RFC3339Nano)
	if !p.LANAt.IsZero() {
		lanDataAt.Store(p.LANAt.UnixNano())
	}
	l.mu.Lock()
	first := l.last == nil
	l.mu.Unlock()
	if sig == l.sig && topic == l.topic && !first {
		return
	}
	// Trạng thái cảnh báo không đổi: chỉ số đếm của cảnh báo đang mở tăng thì gom (since giữ nguyên để lần đẩy sau
	// vẫn mang đủ các cảnh báo đã đổi), tối đa mỗi liveCoalesce; dữ liệu trang LAN / sức khỏe đổi thì tối đa mỗi
	// liveTopicEvery (lấy nhịp ngắn hơn khi cả hai cùng đổi).
	if !first && state == l.state {
		wait := liveCoalesce
		if topic != l.topic {
			wait = liveTopicEvery
		}
		if time.Since(l.pushed) < wait {
			return
		}
	}
	if p.LastChange.After(l.since) {
		l.since = p.LastChange
	}
	l.sig, l.state, l.topic, l.pushed = sig, state, topic, time.Now()
	invalidateDevices() // trình duyệt sắp tải lại theo thông báo này: đọc danh sách máy mới
	b, _ := json.Marshal(LivePulse{Pulse: p, RulesPending: l.rules, At: time.Now().UTC()})
	l.mu.Lock()
	l.last = b
	for ch := range l.subs {
		select {
		case ch <- b:
		default: // trình duyệt không đọc kịp: bỏ gói này, gói sau mang số liệu mới hơn
		}
	}
	l.mu.Unlock()
}

func (l *Live) subscribe() (chan []byte, []byte, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || len(l.subs) >= liveMaxSubs {
		return nil, nil, false
	}
	ch := make(chan []byte, 4)
	l.subs[ch] = struct{}{}
	if len(l.subs) == 1 {
		select {
		case l.wake <- struct{}{}:
		default:
		}
	}
	return ch, l.last, true
}

func (l *Live) unsubscribe(ch chan []byte) {
	l.mu.Lock()
	delete(l.subs, ch)
	l.mu.Unlock()
}

// Handler: GET /admin/v1/stream (quyền Chỉ xem trở lên).
func (l *Live) Handler(am *auth.Manager) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ch, last, ok := l.subscribe()
		if !ok {
			httpx.WriteError(w, http.StatusServiceUnavailable, "quá nhiều trình duyệt đang mở luồng thông báo")
			return
		}
		defer l.unsubscribe(ch)
		rc := http.NewResponseController(w)
		h := w.Header()
		h.Set("Content-Type", "text/event-stream; charset=utf-8")
		h.Set("Cache-Control", "no-store")
		h.Set("X-Accel-Buffering", "no")
		w.WriteHeader(http.StatusOK)
		send := func(s string) bool {
			_ = rc.SetWriteDeadline(time.Now().Add(liveWrite))
			if _, err := w.Write([]byte(s)); err != nil {
				return false
			}
			return rc.Flush() == nil
		}
		// retry: trình duyệt tự nối lại sau 5 giây khi mất kết nối.
		if !send("retry: 5000\n\n") {
			return
		}
		if last != nil && !send("event: pulse\ndata: "+string(last)+"\n\n") {
			return
		}
		ping := time.NewTicker(livePing)
		defer ping.Stop()
		recheck := time.NewTicker(liveRecheck)
		defer recheck.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-l.done:
				return
			case b := <-ch:
				if !send("event: pulse\ndata: " + string(b) + "\n\n") {
					return
				}
			case <-ping.C:
				if !send(": ping\n\n") {
					return
				}
			case <-recheck.C:
				// Đã đăng xuất / bị thu hồi phiên / hết hạn 24 giờ: ngắt luồng.
				if am != nil {
					if _, ok := am.Identify(r); !ok {
						send("event: logout\ndata: {}\n\n")
						return
					}
				}
			}
		}
	})
}
