package app

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// Bộ nhớ tạm danh sách máy cho web quản trị (từ 04/12/2026). Trang Máy, Sức khỏe máy, Tổng quan, Chờ duyệt mỗi lần
// tải đều cần cả danh sách máy (lọc / chia trang trong bộ nhớ); trước đây mỗi yêu cầu đọc lại DB, nên vài người cùng
// mở web hoặc luồng tức thời làm trang tải lại là đọc lại cả nghìn dòng. Nay đọc một lần, dùng chung tối đa devCacheTTL.
//
// Không thấy dữ liệu cũ khi có thay đổi đáng kể: bộ nhớ tạm bỏ ngay khi
//   - luồng tức thời đẩy thông báo mới (trình duyệt tải lại sau thông báo luôn đọc dữ liệu mới), hoặc
//   - có thao tác ghi trên web quản trị (duyệt / thu hồi máy, sửa siêu thị, nhãn...).
//
// Thay đổi nhỏ không đẩy thông báo (giờ gọi về, sức khỏe) cũ tối đa devCacheTTL.
const devCacheTTL = 5 * time.Second

// devGen: tăng mỗi lần dữ liệu máy cần đọc lại (invalidateDevices).
var devGen atomic.Uint64

// invalidateDevices: lần đọc danh sách máy sau đó lấy từ DB.
func invalidateDevices() { devGen.Add(1) }

// DeviceCache: danh sách máy theo trạng thái, dùng chung giữa các yêu cầu. nil trong Deps = không dùng (test).
type DeviceCache struct {
	ttl time.Duration
	mu  sync.Mutex
	ent map[string]*devEntry
}

type devEntry struct {
	mu   sync.Mutex // giữ trong lúc đọc DB: nhiều yêu cầu cùng lúc chỉ đọc một lần
	ok   bool
	at   time.Time
	gen  uint64
	list []Device
}

// NewDeviceCache tạo bộ nhớ tạm (ttl <= 0 = devCacheTTL).
func NewDeviceCache(ttl time.Duration) *DeviceCache {
	if ttl <= 0 {
		ttl = devCacheTTL
	}
	return &DeviceCache{ttl: ttl, ent: map[string]*devEntry{}}
}

// get: danh sách máy trạng thái status. Danh sách trả về DÙNG CHUNG: người gọi chỉ đọc, không sửa / sắp xếp tại chỗ.
func (c *DeviceCache) get(ctx context.Context, reg Registry, status string) ([]Device, error) {
	c.mu.Lock()
	e := c.ent[status]
	if e == nil {
		e = &devEntry{}
		c.ent[status] = e
	}
	c.mu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	g := devGen.Load() // đọc trước khi hỏi DB: bị bỏ trong lúc đang đọc thì lần sau đọc lại
	if e.ok && e.gen == g && time.Since(e.at) < c.ttl {
		return e.list, nil
	}
	list, err := reg.ListDevices(ctx, status)
	if err != nil {
		return nil, err
	}
	e.ok, e.at, e.gen, e.list = true, time.Now(), g, list
	return list, nil
}

// devices: danh sách máy cho web quản trị (qua bộ nhớ tạm nếu có). Chỉ đọc, không sửa phần tử.
func (a deviceAPI) devices(ctx context.Context, status string) ([]Device, error) {
	if a.d.Devices != nil {
		return a.d.Devices.get(ctx, a.d.Registry, status)
	}
	return a.d.Registry.ListDevices(ctx, status)
}

// invalidateOnWrite: thao tác ghi trên web quản trị (không phải GET / HEAD) xong thì bỏ bộ nhớ tạm danh sách máy.
func invalidateOnWrite(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			next.ServeHTTP(w, r)
			return
		}
		// Bỏ ngay trước khi trả lời (dữ liệu đã ghi xong), để trình duyệt nhận trả lời rồi tải lại không kịp đọc bản
		// cũ; bỏ thêm lần nữa khi xong cho chắc.
		next.ServeHTTP(&invalidatingWriter{ResponseWriter: w}, r)
		invalidateDevices()
	})
}

type invalidatingWriter struct {
	http.ResponseWriter
	done bool
}

func (w *invalidatingWriter) mark() {
	if !w.done {
		w.done = true
		invalidateDevices()
	}
}

func (w *invalidatingWriter) WriteHeader(code int) { w.mark(); w.ResponseWriter.WriteHeader(code) }

func (w *invalidatingWriter) Write(b []byte) (int, error) { w.mark(); return w.ResponseWriter.Write(b) }

func (w *invalidatingWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
