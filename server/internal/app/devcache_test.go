package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// countingList: Registry đếm số lần đọc danh sách máy.
type countingList struct {
	*fakeRegistry
	n atomic.Int32
}

func (c *countingList) ListDevices(ctx context.Context, status string) ([]Device, error) {
	c.n.Add(1)
	time.Sleep(5 * time.Millisecond) // như một câu SQL: các yêu cầu cùng lúc phải chờ chung một lần đọc
	return c.fakeRegistry.ListDevices(ctx, status)
}

func TestDeviceCache(t *testing.T) {
	reg := &countingList{fakeRegistry: newFakeRegistry()}
	c := NewDeviceCache(200 * time.Millisecond)
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.get(ctx, reg, DeviceApproved); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n := reg.n.Load(); n != 1 {
		t.Fatalf("20 yêu cầu cùng lúc phải đọc DB 1 lần, đọc %d", n)
	}
	c.get(ctx, reg, DevicePending) // trạng thái khác: đọc riêng
	if n := reg.n.Load(); n != 2 {
		t.Fatalf("trạng thái khác phải đọc riêng: %d", n)
	}
	invalidateDevices()
	c.get(ctx, reg, DeviceApproved)
	if n := reg.n.Load(); n != 3 {
		t.Fatalf("bỏ bộ nhớ tạm thì phải đọc lại: %d", n)
	}
	c.get(ctx, reg, DeviceApproved)
	if n := reg.n.Load(); n != 3 {
		t.Fatalf("còn hạn thì không đọc lại: %d", n)
	}
	time.Sleep(250 * time.Millisecond)
	c.get(ctx, reg, DeviceApproved)
	if n := reg.n.Load(); n != 4 {
		t.Fatalf("hết hạn thì phải đọc lại: %d", n)
	}
}

// Thao tác ghi trên web: bộ nhớ tạm bỏ trước khi trả lời; GET không bỏ.
func TestInvalidateOnWrite(t *testing.T) {
	var atWrite uint64
	h := invalidateOnWrite(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atWrite = devGen.Load()
		w.WriteHeader(http.StatusOK)
	}))
	g := devGen.Load()
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/admin/v1/devices", nil))
	if devGen.Load() != g {
		t.Fatal("GET không được bỏ bộ nhớ tạm")
	}
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/admin/v1/devices/1/approve", nil))
	if atWrite != g || devGen.Load() < g+2 {
		t.Fatalf("POST: phải bỏ khi trả lời và khi xong (gen %d → %d)", g, devGen.Load())
	}
}

// countingPulse: đếm số lần luồng tức thời hỏi DB.
type countingPulse struct {
	*fakeRegistry
	n atomic.Int32
}

func (c *countingPulse) Pulse(context.Context, time.Time) (Pulse, error) {
	c.n.Add(1)
	return Pulse{}, nil
}

// Heartbeat dồn dập (mỗi lần gọi nudgeLive) không làm luồng tức thời hỏi DB quá 1 lần / liveMinGap.
func TestLiveMinGap(t *testing.T) {
	reg := &countingPulse{fakeRegistry: newFakeRegistry()}
	l := NewLive(Deps{Registry: reg})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { l.Run(ctx); close(done) }()
	ch, _, ok := l.subscribe()
	if !ok {
		t.Fatal("không mở được luồng")
	}
	go func() {
		for range ch {
		}
	}()
	end := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(end) {
		nudgeLive()
		time.Sleep(2 * time.Millisecond) // ~500 lần đánh thức / giây
	}
	cancel()
	<-done
	n := reg.n.Load()
	if n < 2 || n > 4 {
		t.Fatalf("2,5 giây đánh thức liên tục: phải hỏi DB 2–4 lần (1 lần / giây), hỏi %d", n)
	}
}
