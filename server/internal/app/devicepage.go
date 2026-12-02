package app

import (
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/text/unicode/norm"

	"github.com/thangkes/SCS-System/server/internal/auth"
	"github.com/thangkes/SCS-System/server/internal/httpx"
)

// Chia trang phía server cho trang Máy, Sức khỏe máy và ô đếm Tổng quan (đội máy lên hàng chục nghìn máy: trình
// duyệt không tải cả danh sách nữa). Lọc / gom / sắp xếp làm trong bộ nhớ trên đúng danh sách ListDevices (câu SQL
// đã chạy thật), không thêm SQL mới: vài chục nghìn máy vẫn chỉ vài chục ms; trình duyệt chỉ nhận một trang.

const (
	devPageStores    = 20  // siêu thị mỗi trang (trang Máy)
	devPageHealth    = 50  // máy mỗi trang (trang Sức khỏe máy)
	devPageMax       = 200 // cỡ trang tối đa trình duyệt xin được
	devRecentContact = 30 * time.Minute
)

// fold: bỏ dấu tiếng Việt + chữ thường, để gõ "nguyen van a" vẫn khớp "Nguyễn Văn A".
func fold(s string) string {
	var b strings.Builder
	for _, r := range norm.NFD.String(s) {
		switch {
		case unicode.Is(unicode.Mn, r):
		case r == 'đ' || r == 'Đ':
			b.WriteByte('d')
		default:
			b.WriteRune(unicode.ToLower(r))
		}
	}
	return strings.TrimSpace(b.String())
}

var personCodeRe = regexp.MustCompile(`^\s*(\d{3,32})\s*[-–—:]\s*(.*)$`)

// personCode: mã người trong giá trị "mã - Tên" (rỗng = không có mã).
func personCode(v string) string {
	if m := personCodeRe.FindStringSubmatch(v); m != nil {
		return m[1]
	}
	return ""
}

// healthView: phần sức khỏe trang cần (Health lưu dạng JSON trong Device).
type healthView struct {
	Issues *[]struct {
		Code string `json:"code"`
		Text string `json:"text"`
	} `json:"issues"`
	Smart string `json:"smart"`
}

// healthOf: mức sức khỏe của máy: "note" (có ghi nhận), "ok", "none" (chưa gửi); kèm phần đã đọc.
func healthOf(d *Device) (string, healthView) {
	var h healthView
	if len(d.Health) == 0 || json.Unmarshal(d.Health, &h) != nil || h.Issues == nil {
		return "none", h
	}
	if len(*h.Issues) > 0 {
		return "note", h
	}
	return "ok", h
}

// alertLevel: màu của cảnh báo đang mở trên trang Máy: đỏ = nghiêm trọng hoặc mất liên lạc, vàng = còn lại.
func alertLevel(a Alert) string {
	if a.Severity == "critical" || a.Kind == "offline" {
		return "bad"
	}
	return "warn"
}

var levelRank = map[string]int{"none": -1, "ok": 0, "warn": 1, "bad": 2}

func worse(a, b string) string {
	if levelRank[b] > levelRank[a] {
		return b
	}
	return a
}

// pageArgs: số trang (từ 0) và cỡ trang trong query.
func pageArgs(r *http.Request, def int) (int, int) {
	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	size, err := strconv.Atoi(q.Get("size"))
	if err != nil || size <= 0 {
		size = def
	}
	return max(page, 0), min(size, devPageMax)
}

// clampPage: trang hợp lệ (vượt cuối thì về trang cuối) và số trang.
func clampPage(page, size, n int) (int, int) {
	pages := max(1, (n+size-1)/size)
	return min(page, pages-1), pages
}

// StoreGroup: một siêu thị trên trang Máy.
type StoreGroup struct {
	Code    string     `json:"code"`
	Info    *StoreInfo `json:"info,omitempty"`
	Level   string     `json:"level"` // ok | warn | bad (none = danh sách máy thu hồi / từ chối)
	Bad     int        `json:"bad"`
	Warn    int        `json:"warn"`
	Pending int        `json:"pending"`
	Last    time.Time  `json:"last,omitzero"`
	Devices []Device   `json:"devices"`
	Levels  []string   `json:"levels"` // màu từng máy, cùng thứ tự Devices
	Shown   []int64    `json:"shown"`  // máy khớp tìm kiếm (mở sẵn khi tìm theo máy)
}

// storeFilter: bộ lọc trang Máy.
type storeFilter struct {
	q, mgr, lead string
	codes        []string
	sick         bool
	mine         string // mã người của tài khoản đang xem (rỗng = không lọc)
}

func (f storeFilter) match(code string, info *StoreInfo) bool {
	if len(f.codes) > 0 && !slices.ContainsFunc(f.codes, func(c string) bool { return strings.HasPrefix(code, c) }) {
		return false
	}
	person := func(v, want string) bool {
		if want == "" {
			return true
		}
		if info == nil {
			return false
		}
		if strings.Trim(want, "0123456789") == "" {
			return personCode(v) == want
		}
		return strings.Contains(fold(v), want)
	}
	var mgr, lead string
	if info != nil {
		mgr, lead = info.Manager, info.Leader
	}
	if !person(mgr, f.mgr) || !person(lead, f.lead) {
		return false
	}
	if f.mine != "" {
		if info == nil {
			return false
		}
		if !slices.ContainsFunc([]string{info.Manager, info.Deputy, info.Leader, info.DeputyDepartment},
			func(v string) bool { return personCode(v) == f.mine }) {
			return false
		}
	}
	return true
}

func (f storeFilter) infoHit(info *StoreInfo) bool {
	if info == nil {
		return false
	}
	return slices.ContainsFunc(append([]string{info.Name, info.Organization, info.Manager, info.Deputy, info.Leader,
		info.DeputyDepartment}, info.IPs...), func(v string) bool { return strings.Contains(fold(v), f.q) })
}

func (f storeFilter) devHit(d *Device) bool {
	vals := []string{d.Hostname, d.StoreCode, d.LastIP, d.EnrollIP, d.KeyID}
	if d.Rules != nil && d.Rules.Name != "" {
		vals = append(vals, d.Rules.Name+"@"+d.Rules.Version)
	}
	return slices.ContainsFunc(vals, func(v string) bool { return strings.Contains(fold(v), f.q) })
}

// groupStores: gom máy theo siêu thị, lọc, tô màu theo cảnh báo đang mở, sắp đỏ → vàng → xanh rồi theo mã
// (máy chưa có mã siêu thị xếp cuối). colored = danh sách máy đang hoạt động.
func groupStores(list []Device, alerts []Alert, pending []Device, stores map[string]*StoreInfo, f storeFilter, colored bool) []StoreGroup {
	byDev, byStore, pendingBy := map[int64]string{}, map[string]string{}, map[string]int{}
	if colored {
		for _, a := range alerts {
			l := alertLevel(a)
			switch {
			case a.DeviceID != 0:
				byDev[a.DeviceID] = worse(cmpOr(byDev[a.DeviceID], "ok"), l)
			case a.StoreCode != "" && a.Kind != "enroll_request":
				byStore[a.StoreCode] = worse(cmpOr(byStore[a.StoreCode], "ok"), l)
			}
		}
		for _, d := range pending {
			pendingBy[d.StoreCode]++
		}
	}
	idx := map[string]int{}
	var groups []StoreGroup
	for _, d := range list {
		if f.sick {
			if lv, _ := healthOf(&d); lv != "note" {
				continue
			}
		}
		i, ok := idx[d.StoreCode]
		if !ok {
			i = len(groups)
			idx[d.StoreCode] = i
			groups = append(groups, StoreGroup{Code: d.StoreCode, Info: stores[d.StoreCode]})
		}
		groups[i].Devices = append(groups[i].Devices, d)
	}
	out := groups[:0]
	for _, g := range groups {
		if !f.match(g.Code, g.Info) {
			continue
		}
		slices.SortStableFunc(g.Devices, func(x, y Device) int {
			tx, ty := x.TN, y.TN
			if tx == 0 {
				tx = 99
			}
			if ty == 0 {
				ty = 99
			}
			if tx != ty {
				return tx - ty
			}
			return strings.Compare(x.Hostname, y.Hostname)
		})
		all := f.q == "" || strings.Contains(fold(g.Code), f.q) || f.infoHit(g.Info)
		g.Shown = []int64{}
		g.Levels = make([]string, len(g.Devices))
		g.Level = "none"
		if colored {
			g.Level = cmpOr(byStore[g.Code], "ok")
		}
		for i := range g.Devices {
			d := &g.Devices[i]
			if all || f.devHit(d) {
				g.Shown = append(g.Shown, d.ID)
			}
			lv := "none"
			if colored {
				lv = cmpOr(byDev[d.ID], "ok")
				g.Level = worse(g.Level, lv)
			}
			g.Levels[i] = lv
			switch lv {
			case "bad":
				g.Bad++
			case "warn":
				g.Warn++
			}
			if d.LastSeen.After(g.Last) {
				g.Last = d.LastSeen
			}
		}
		if len(g.Shown) == 0 {
			continue
		}
		if g.Pending = pendingBy[g.Code]; g.Pending > 0 {
			g.Level = worse(g.Level, "warn")
		}
		out = append(out, g)
	}
	slices.SortStableFunc(out, func(x, y StoreGroup) int {
		if r := levelRank[y.Level] - levelRank[x.Level]; r != 0 {
			return r
		}
		if (x.Code == "") != (y.Code == "") {
			if x.Code == "" {
				return 1
			}
			return -1
		}
		return strings.Compare(x.Code, y.Code)
	})
	return out
}

func cmpOr(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// storeMap: thông tin siêu thị theo mã (không có kho thông tin = rỗng, trang vẫn hiện).
func (a deviceAPI) storeMap(r *http.Request) map[string]*StoreInfo {
	out := map[string]*StoreInfo{}
	sd, ok := a.d.Registry.(StoreDirectory)
	if !ok {
		return out
	}
	list, err := sd.ListStores(r.Context())
	if err != nil {
		a.d.Log.Warn("đọc thông tin siêu thị thất bại", "err", err)
		return out
	}
	for i := range list {
		out[list[i].Code] = &list[i]
	}
	return out
}

func (a deviceAPI) failList(w http.ResponseWriter, what string, err error) {
	a.d.Log.Error(what, "err", err)
	httpx.WriteError(w, http.StatusInternalServerError, "lỗi nội bộ")
}

// stores: GET /admin/v1/devices/stores?status=approved&q=&sick=1&store=13645,14390&manager=&leader=&mine=1&page=0&size=20
// — trang Máy: một trang siêu thị (đủ máy của mỗi siêu thị) và số đếm của cả danh sách đã lọc.
func (a deviceAPI) stores(w http.ResponseWriter, r *http.Request) {
	if !a.ready(w) {
		return
	}
	q := r.URL.Query()
	status := cmpOr(q.Get("status"), DeviceApproved)
	switch status {
	case DeviceApproved, DeviceRejected, DeviceRevoked:
	default:
		httpx.WriteError(w, http.StatusBadRequest, "status không hợp lệ")
		return
	}
	f := storeFilter{q: fold(q.Get("q")), mgr: fold(q.Get("manager")), lead: fold(q.Get("leader")), sick: q.Get("sick") == "1"}
	for _, c := range strings.FieldsFunc(q.Get("store"), func(r rune) bool { return r == ',' || r == ';' || unicode.IsSpace(r) }) {
		f.codes = append(f.codes, c)
	}
	if q.Get("mine") == "1" {
		f.mine = "-" // tài khoản không có mã: không siêu thị nào khớp
		if s, ok := auth.FromContext(r.Context()); ok && s.Account != "" {
			f.mine = s.Account
		}
	}
	ctx := r.Context()
	list, err := a.d.Registry.ListDevices(ctx, status)
	if err != nil {
		a.failList(w, "đọc danh sách máy thất bại", err)
		return
	}
	colored := status == DeviceApproved
	var alerts []Alert
	var pending []Device
	if colored {
		if alerts, err = a.d.Registry.ListAlerts(ctx, false); err != nil {
			a.failList(w, "đọc cảnh báo thất bại", err)
			return
		}
		if pending, err = a.d.Registry.ListDevices(ctx, DevicePending); err != nil {
			a.failList(w, "đọc máy chờ duyệt thất bại", err)
			return
		}
	}
	groups := groupStores(list, alerts, pending, a.storeMap(r), f, colored)
	page, size := pageArgs(r, devPageStores)
	page, pages := clampPage(page, size, len(groups))
	nDev, bad, warn := 0, 0, 0
	for _, g := range groups {
		nDev += len(g.Shown)
		switch g.Level {
		case "bad":
			bad++
		case "warn":
			warn++
		}
	}
	slice := groups[min(page*size, len(groups)):min(page*size+size, len(groups))]
	if slice == nil {
		slice = []StoreGroup{}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "groups": slice, "stores": len(groups), "devices": nDev,
		"bad": bad, "warn": warn, "total": len(list), "page": page, "pages": pages, "size": size})
}

// HealthCounts: số đếm trang Sức khỏe máy trên mọi máy đang hoạt động (không theo bộ lọc).
type HealthCounts struct {
	Level map[string]int `json:"level"` // note | ok | none
	Kinds map[string]int `json:"kinds"` // loại ghi nhận → số máy
	Smart map[string]int `json:"smart"` // tình trạng SMART → số máy ("none" = chưa rõ)
}

// health: GET /admin/v1/devices/health?level=note|ok|none|all&kind=&smart=&q=&page=0&size=50 — trang Sức khỏe máy.
func (a deviceAPI) health(w http.ResponseWriter, r *http.Request) {
	if !a.ready(w) {
		return
	}
	q := r.URL.Query()
	level, kind, smart, text := cmpOr(q.Get("level"), "note"), q.Get("kind"), q.Get("smart"), fold(q.Get("q"))
	list, err := a.d.Registry.ListDevices(r.Context(), DeviceApproved)
	if err != nil {
		a.failList(w, "đọc danh sách máy thất bại", err)
		return
	}
	stores := map[string]*StoreInfo{}
	if text != "" {
		stores = a.storeMap(r)
	}
	cnt := HealthCounts{Level: map[string]int{"note": 0, "ok": 0, "none": 0}, Kinds: map[string]int{}, Smart: map[string]int{}}
	type row struct {
		d *Device
		n int
	}
	var rows []row
	for i := range list {
		d := &list[i]
		lv, h := healthOf(d)
		cnt.Level[lv]++
		var issues []string
		kinds := map[string]bool{}
		if h.Issues != nil {
			for _, is := range *h.Issues {
				kinds[strings.SplitN(is.Code, ":", 2)[0]] = true
				issues = append(issues, is.Text)
			}
		}
		for k := range kinds {
			cnt.Kinds[k]++
		}
		sm := cmpOr(h.Smart, "none")
		cnt.Smart[sm]++
		if (level != "all" && lv != level) || (kind != "" && !kinds[kind]) || (smart != "" && sm != smart) {
			continue
		}
		if text != "" {
			vals := append([]string{d.Hostname, d.StoreCode}, issues...)
			if s := stores[d.StoreCode]; s != nil {
				vals = append(vals, s.Name)
			}
			if !slices.ContainsFunc(vals, func(v string) bool { return strings.Contains(fold(v), text) }) {
				continue
			}
		}
		rows = append(rows, row{d, len(issues)})
	}
	slices.SortStableFunc(rows, func(x, y row) int {
		if x.n != y.n {
			return y.n - x.n
		}
		return strings.Compare(x.d.Hostname, y.d.Hostname)
	})
	page, size := pageArgs(r, devPageHealth)
	page, pages := clampPage(page, size, len(rows))
	out := []Device{}
	for _, x := range rows[min(page*size, len(rows)):min(page*size+size, len(rows))] {
		out = append(out, *x.d)
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "devices": out, "matched": len(rows), "total": len(list),
		"counts": cnt, "page": page, "pages": pages, "size": size})
}

// summary: GET /admin/v1/devices/summary — ô đếm Tổng quan: máy đang hoạt động, số siêu thị, máy gọi về trong 30
// phút, máy chờ duyệt, máy có ghi nhận sức khỏe.
func (a deviceAPI) summary(w http.ResponseWriter, r *http.Request) {
	if !a.ready(w) {
		return
	}
	list, err := a.d.Registry.ListDevices(r.Context(), DeviceApproved)
	if err != nil {
		a.failList(w, "đọc danh sách máy thất bại", err)
		return
	}
	pending, err := a.d.Registry.ListDevices(r.Context(), DevicePending)
	if err != nil {
		a.failList(w, "đọc máy chờ duyệt thất bại", err)
		return
	}
	stores := map[string]bool{}
	recent := 0
	now := time.Now()
	for _, d := range list {
		if d.StoreCode != "" {
			stores[d.StoreCode] = true
		}
		if !d.LastSeen.IsZero() && now.Sub(d.LastSeen) < devRecentContact {
			recent++
		}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "approved": len(list), "stores": len(stores),
		"recent": recent, "pending": len(pending)})
}
