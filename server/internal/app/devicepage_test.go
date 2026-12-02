package app

import (
	"encoding/json"
	"testing"
	"time"
)

func TestFold(t *testing.T) {
	if got := fold("  Nguyễn Văn Đức "); got != "nguyen van duc" {
		t.Fatalf("fold = %q", got)
	}
}

func TestGroupStores(t *testing.T) {
	now := time.Now()
	ok := json.RawMessage(`{"issues":[]}`)
	sick := json.RawMessage(`{"issues":[{"code":"disk_full:/","text":"Ổ đầy"}]}`)
	list := []Device{
		{ID: 1, Hostname: "100-TN2-SEC", StoreCode: "100", TN: 2, Health: ok, LastSeen: now},
		{ID: 2, Hostname: "100-TN1-PRI", StoreCode: "100", TN: 1, Health: sick},
		{ID: 3, Hostname: "200-TN1-PRI", StoreCode: "200", TN: 1},
		{ID: 4, Hostname: "lab", StoreCode: ""},
		{ID: 5, Hostname: "300-TN1-PRI", StoreCode: "300", TN: 1, KeyID: "abcdef"},
	}
	alerts := []Alert{{DeviceID: 3, Kind: "offline", Severity: "high"}, {DeviceID: 5, Kind: "event", Severity: "high"}}
	stores := map[string]*StoreInfo{"100": {Code: "100", Name: "Bách Hóa Gò Vấp", Manager: "12345 - Trần Thị Hoa"}}

	g := groupStores(list, alerts, nil, stores, storeFilter{}, true)
	order := []string{}
	for _, x := range g {
		order = append(order, x.Code+":"+x.Level)
	}
	want := []string{"200:bad", "300:warn", "100:ok", ":ok"}
	if len(order) != len(want) {
		t.Fatalf("order = %v", order)
	}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("order = %v, want %v", order, want)
		}
	}
	if g[2].Devices[0].ID != 2 || len(g[2].Shown) != 2 {
		t.Fatalf("store 100 devices not sorted by TN / shown: %+v", g[2])
	}

	// Tìm theo tên siêu thị không dấu: cả siêu thị hiện; tìm theo mã khóa: chỉ máy đó.
	if g := groupStores(list, nil, nil, stores, storeFilter{q: fold("go vap")}, true); len(g) != 1 || len(g[0].Shown) != 2 {
		t.Fatalf("store-name search: %+v", g)
	}
	if g := groupStores(list, nil, nil, stores, storeFilter{q: "abcdef"}, true); len(g) != 1 || g[0].Code != "300" {
		t.Fatalf("key search: %+v", g)
	}
	// Quản lý theo mã (đúng mã) và theo tên (một phần, không dấu); máy có ghi nhận sức khỏe; lọc mã kho theo đầu mã.
	if g := groupStores(list, nil, nil, stores, storeFilter{mgr: "12345"}, true); len(g) != 1 || g[0].Code != "100" {
		t.Fatalf("manager code: %+v", g)
	}
	if g := groupStores(list, nil, nil, stores, storeFilter{mgr: fold("tran thi")}, true); len(g) != 1 {
		t.Fatalf("manager name: %+v", g)
	}
	if g := groupStores(list, nil, nil, stores, storeFilter{mine: "12345"}, true); len(g) != 1 {
		t.Fatalf("mine: %+v", g)
	}
	if g := groupStores(list, nil, nil, stores, storeFilter{sick: true}, true); len(g) != 1 || len(g[0].Devices) != 1 {
		t.Fatalf("sick: %+v", g)
	}
	if g := groupStores(list, nil, nil, stores, storeFilter{codes: []string{"2", "3"}}, true); len(g) != 2 {
		t.Fatalf("codes: %+v", g)
	}
	// Máy chờ duyệt trong siêu thị: vàng.
	if g := groupStores(list, nil, []Device{{StoreCode: "100"}}, stores, storeFilter{codes: []string{"100"}}, true); g[0].Level != "warn" || g[0].Pending != 1 {
		t.Fatalf("pending: %+v", g)
	}
}

func TestClampPage(t *testing.T) {
	if p, n := clampPage(9, 20, 41); p != 2 || n != 3 {
		t.Fatalf("clamp = %d/%d", p, n)
	}
	if p, n := clampPage(0, 20, 0); p != 0 || n != 1 {
		t.Fatalf("empty = %d/%d", p, n)
	}
}
