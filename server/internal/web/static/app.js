// SCS-System · giao diện quản trị.
// Không dùng thư viện ngoài, không có script/style inline (CSP chặn). Mọi giá trị
// đưa vào HTML đều đi qua esc() để không bị chèn mã.
'use strict';

(() => {
  const THEME_KEY = 'scs-theme';
  const NAME_KEY = 'scs-login-name';

  // Người đang đăng nhập, lấy từ /auth/me: { id, name, role, level, level_name, account }.
  let me = null;
  let pendingCount = 0; // số máy chờ duyệt
  // Mức quyền: số nhỏ = quyền cao, mức trên có mọi quyền của mức dưới (server cũng kiểm bằng 403).
  const LV = { root: 0, cluster: 1, rules: 2, agents: 3, servers: 4, incidents: 5, agentInfo: 6, view: 7 };
  const LEVEL_NAMES = ['Quản trị gốc', 'Duyệt cụm server', 'Duyệt và phát hành rule', 'Duyệt agent, phát hành bản cập nhật',
    'Địa chỉ server gửi cho agent', 'Xác nhận sự cố', 'Chỉnh thông tin agent', 'Chỉ xem'];
  const myLevel = () => (me && Number.isInteger(me.level) ? me.level : LV.view);
  const can = (need) => !!me && myLevel() <= need;
  // Mức 7 (Chỉ xem) chỉ thấy các trang này; trang khác ẩn khỏi menu và server cũng chặn API đọc của chúng.
  const VIEW_ROUTES = new Set(['', 'may', 'canh-bao', 'mat-lien-lac', 'suc-khoe', 'thiet-bi-lan']);
  const routeOK = (r) => myLevel() < LV.view || VIEW_ROUTES.has(r);
  const isAdmin = () => can(LV.root); // quản trị gốc
  const canAccounts = () => can(LV.cluster); // trang Tài khoản: gốc (tất cả) và mức 1 (chỉ mức 5–7)

  // ---------------------------------------------------------------- tiện ích
  const $ = (sel, el = document) => el.querySelector(sel);
  const $$ = (sel, el = document) => [...el.querySelectorAll(sel)];
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  const local = {
    get(k) { try { return localStorage.getItem(k); } catch { return null; } },
    set(k, v) { try { localStorage.setItem(k, v); } catch { /* bỏ qua */ } },
  };

  const nf = new Intl.NumberFormat('vi-VN');
  const fmtNum = (n) => nf.format(n);
  const fmtTime = (d) => d.toLocaleString('vi-VN', { hour: '2-digit', minute: '2-digit', day: '2-digit', month: '2-digit' });
  function ago(d) {
    const s = Math.max(0, Math.round((Date.now() - d.getTime()) / 1000));
    if (s < 60) return `${s} giây trước`;
    if (s < 3600) return `${Math.floor(s / 60)} phút trước`;
    if (s < 86400) return `${Math.floor(s / 3600)} giờ trước`;
    return `${Math.floor(s / 86400)} ngày trước`;
  }

  const ICON = {
    check: '<svg viewBox="0 0 24 24"><path d="M5 12l5 5 9-10"/></svg>',
    warn: '<svg viewBox="0 0 24 24"><path d="M12 3 2 20h20L12 3zM12 10v4M12 17h.01"/></svg>',
    copy: '<svg viewBox="0 0 24 24"><rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/></svg>',
    clock: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>',
  };

  // ---------------------------------------------------------------- API
  // Phiên nằm trong cookie HttpOnly do server đặt, trình duyệt tự gửi kèm.
  async function api(path, opts = {}) {
    return fetch(path, { ...opts, cache: 'no-store', credentials: 'same-origin' });
  }

  // ---------------------------------------------------------------- dữ liệu mẫu
  // Sinh cố định theo seed để lần nào mở cũng giống nhau. Chỉ dùng khi admin API chưa có.

  const SEV = {
    critical: ['pill-bad', 'Nghiêm trọng'],
    high: ['pill-warn', 'Cao'],
    medium: ['pill-info', 'Trung bình'],
    low: ['', 'Thấp'],
  };
  const pill = ([cls, label]) => `<span class="pill ${cls}">${esc(label)}</span>`;

  // ---------------------------------------------------------------- khung
  // Vùng nội dung; được thay bằng phần tử mới mỗi lần đổi trang để bỏ listener của trang trước.
  let view = $('#view');
  let refreshTimer = null;
  // liveReload: trang hiện tại tự tải lại khi luồng thông báo báo có thay đổi (null = không).
  let liveReload = null;
  // liveTopic: dữ liệu riêng trang đang xem theo dõi ngoài cảnh báo ('lan' = Thiết bị LAN, 'health' = sức khỏe máy;
  // null = không). Gói thông báo chỉ đổi dữ liệu đó thì chỉ trang theo dõi nó tải lại.
  let liveTopic = null;

  function setTitle(t) {
    $('#page-title').textContent = t;
    document.title = `${t} · SCS`;
  }

  function toast(msg) {
    const el = document.createElement('div');
    el.className = 'toast';
    el.textContent = msg;
    $('#toasts').append(el);
    setTimeout(() => el.remove(), 3600);
  }

  // Hộp thoại xác nhận; trả Promise<boolean>.
  function confirmBox(title, bodyHTML, okLabel, danger) {
    const dlg = $('#dialog');
    $('#dialog-title').textContent = title;
    $('#dialog-body').innerHTML = bodyHTML;
    $('#dialog-actions').innerHTML =
      `<button class="btn" value="cancel">Hủy</button>` +
      `<button class="btn ${danger ? 'btn-danger' : 'btn-primary'}" value="ok">${esc(okLabel)}</button>`;
    return new Promise((resolve) => {
      dlg.addEventListener('close', () => resolve(dlg.returnValue === 'ok'), { once: true });
      dlg.showModal();
    });
  }

  function infoBox(title, bodyHTML) {
    const dlg = $('#dialog');
    $('#dialog-title').textContent = title;
    $('#dialog-body').innerHTML = bodyHTML;
    $('#dialog-actions').innerHTML = `<button class="btn btn-primary" value="ok">Đóng</button>`;
    dlg.showModal();
  }

  function openDrawer(title, html) {
    $('#drawer-title').textContent = title;
    $('#drawer-body').innerHTML = html;
    const d = $('#drawer');
    d.classList.add('open');
    d.setAttribute('aria-hidden', 'false');
  }
  function closeDrawer() {
    const d = $('#drawer');
    d.classList.remove('open');
    d.setAttribute('aria-hidden', 'true');
    flushLive();
  }


  // Thuộc tính cho nút ghi: chưa đủ mức quyền thì khóa nút (server cũng chặn bằng 403).
  const adminOnly = (need = LV.root) => (can(need) ? '' : ` disabled title="Cần quyền: ${esc(LEVEL_NAMES[need])}"`);

  // ---------------------------------------------------------------- gọi API
  // Đọc JSON; lỗi thì ném Error mang câu báo của server.
  async function getJSON(path) {
    const r = await api(path);
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || `lỗi ${r.status}`);
    return j;
  }

  async function postJSON(path, body) {
    const r = await api(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: body ? JSON.stringify(body) : '',
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || `lỗi ${r.status}`);
    return j;
  }

  function showLoadError(page, err) {
    page.innerHTML = `<div class="card soon">${ICON.warn}<h2>Không tải được dữ liệu</h2><p>${esc(err.message)}</p></div>`;
  }

  const KIND = {
    enroll_request: 'Máy mới chờ duyệt',
    hostname_invalid: 'Hostname sai quy ước',
    wan_ip_mismatch: 'Gửi từ IP chưa khai báo của siêu thị',
    fingerprint_changed: 'Phần cứng / hệ điều hành thay đổi',
    position_conflict: 'Trùng vị trí TN trong siêu thị',
    offline: 'Mất liên lạc',
    event: 'Sự cố (log mức cao)',
    cert_expiring: 'Chứng chỉ máy sắp hết hạn',
    cert_expired: 'Chứng chỉ máy đã hết hạn',
  };

  // alertText: diễn giải phần chi tiết của cảnh báo thành một câu.
  function alertText(a) {
    const d = a.detail || {};
    switch (a.kind) {
      case 'enroll_request': return [d.ip && `Gửi từ IP ${d.ip}`, d.key_id && `mã khóa ${d.key_id}`].filter(Boolean).join(', ');
      case 'hostname_invalid': return d.error || '';
      case 'wan_ip_mismatch': {
        if (!d.got) return '';
        const ips = (storeCache[a.store_code] && storeCache[a.store_code].ips) || [];
        return `Gửi từ ${d.got}, IP khai báo của siêu thị: ${ips.length ? ips.join(', ') : d.expected}`;
      }
      case 'event':
        if (a.reasons && a.reasons.length) {
          const r = a.reasons[0];
          return `${r.title || r.rule} ×${r.count}${r.sample ? ` — ${r.sample}` : ''}${a.reasons.length > 1 ? ` (+${a.reasons.length - 1} rule khác)` : ''}`;
        }
        return (d.rules || []).slice(0, 4).map((r) => `${r.rule} ×${r.count}`).join(', ');
      case 'offline': return 'Không nghe máy gửi gì; tự đóng khi máy gửi lại';
      case 'cert_expiring': return `Hết hạn ${d.expires ? fmtFull(d.expires) : '?'}, máy chưa tự gia hạn (agent ${d.agent || '?'}; agent bản cũ không tự gia hạn: phát hành bản mới, hoặc chạy "sudo -u scs-agent scs-agent renew" trên máy). Tự đóng khi gia hạn xong`;
      case 'cert_expired': return `Đã hết hạn ${d.expires ? fmtFull(d.expires) : '?'}: máy không gửi được dữ liệu. Thử "sudo -u scs-agent scs-agent renew" trên máy; không được thì cài lại agent (giữ khóa máy). Tự đóng khi gia hạn xong`;
      default: return Object.entries(d).map(([k, v]) => `${k}: ${v}`).join(', ');
    }
  }

  // reasonsHTML: lý do sự cố hiện ngay trong danh sách (tiêu đề rule, mã rule, số lần, dòng log mẫu),
  // không phải mở máy mới xem được. Cảnh báo không phải sự cố thì một dòng diễn giải.
  function reasonsHTML(a, max) {
    const rs = (a.reasons || []).slice(0, max);
    if (!rs.length) {
      const t = alertText(a);
      return t ? `<div class="reason-line">${esc(t)}</div>` : '';
    }
    return rs.map((r) => `<div class="reason">
        <div class="reason-head">${pill(SEV[r.severity] || SEV.low)}<span class="strong">${esc(r.title || r.rule)}</span>
          ${r.title ? `<span class="mono sub-inline">${esc(r.rule)}</span>` : ''}<span class="sub-inline">×${fmtNum(r.count)}${r.last ? ` · lần cuối ${esc(ago(new Date(r.last)))}` : ''}</span></div>
        ${r.sample ? `<code class="reason-sample" title="${esc(r.sample)}">${esc(r.sample)}</code>` : ''}
      </div>`).join('') + ((a.reasons || []).length > max ? `<div class="sub-inline">+${(a.reasons || []).length - max} rule khác</div>` : '');
  }

  // openDeviceById: bấm vào cảnh báo → mở chi tiết máy (tình trạng, dòng thời gian, nút xử lý).
  // openDeviceById: lấy đúng một máy theo mã (không tải cả danh sách — trước đây danh sách bị cắt ở 1000 máy nên
  // máy đăng ký sớm báo "không tìm thấy").
  async function openDeviceById(id, reload) {
    if (!id) return;
    try {
      const r = await api(`/admin/v1/devices/${encodeURIComponent(id)}`);
      if (r.status === 404) { toast('Không tìm thấy máy này (có thể đã bị xóa).'); return; }
      const j = await r.json();
      if (!r.ok) throw new Error(j.error || r.status);
      showDevice(j.device, reload);
    } catch (err) {
      toast(`Không mở được máy: ${err.message}`);
    }
  }

  // Mất liên lạc tách menu riêng: số trên mục Cảnh báo không tính, mục Mất liên lạc có số riêng.
  const isOffline = (a) => a.kind === 'offline';
  // Máy gửi từ IP chưa khai báo của siêu thị: nằm ở trang Chờ duyệt (người duyệt thêm IP vào siêu thị), không ở Cảnh báo.
  const isIPAlert = (a) => a.kind === 'wan_ip_mismatch';
  let ipPendingCount = 0; // số máy đã duyệt đang gửi từ IP chưa khai báo (cộng vào số của mục Chờ duyệt)
  function setAlertCount(alerts) {
    const off = alerts.filter(isOffline).length;
    $('#nav-alerts').textContent = alerts.length - off - alerts.filter(isIPAlert).length || '';
    $('#nav-offline').textContent = off || '';
  }

  async function refreshAlertCount() {
    try { setAlertCount((await getJSON('/admin/v1/alerts')).alerts); } catch { /* bỏ qua */ }
  }

  // ---------------------------------------------------------------- thông báo tức thời
  // Luồng Server-Sent Events /admin/v1/stream (cùng cổng, cùng phiên đăng nhập, không dịch vụ ngoài).
  // Server đẩy số liệu khi có thay đổi: số trên thanh bên cập nhật ngay, trang đang xem tự tải lại,
  // cảnh báo mới hiện ở góc màn hình. Bật "Thông báo" thì thêm thông báo của hệ điều hành và tiếng báo
  // cho cảnh báo mức cao / nghiêm trọng / mất liên lạc (cài đặt lưu trong trình duyệt này).
  const NOTIFY_KEY = 'scs-notify';
  const SEV_RANK = { info: 1, low: 2, medium: 3, high: 4, critical: 5 };
  let live = null;
  let liveSeen = null; // id cảnh báo → mức đã báo (null = chưa nhận gói đầu)
  let liveRetry = null;
  let audioCtx = null;
  const notifyOn = () => local.get(NOTIFY_KEY) === '1';

  function setNotifyButton() {
    const b = $('#notify-btn');
    if (!b) return;
    const on = notifyOn();
    b.classList.toggle('on', on);
    b.title = on ? 'Thông báo đang bật (bấm để tắt)' : 'Bật thông báo và tiếng báo cho cảnh báo mới';
    b.setAttribute('aria-pressed', on ? 'true' : 'false');
  }

  function beep(serious) {
    try {
      audioCtx ||= new AudioContext();
      const t = audioCtx.currentTime;
      (serious ? [880, 660, 880] : [660]).forEach((f, i) => {
        const o = audioCtx.createOscillator();
        const g = audioCtx.createGain();
        o.frequency.value = f;
        g.gain.setValueAtTime(0.0001, t + i * 0.22);
        g.gain.exponentialRampToValueAtTime(0.2, t + i * 0.22 + 0.02);
        g.gain.exponentialRampToValueAtTime(0.0001, t + i * 0.22 + 0.2);
        o.connect(g).connect(audioCtx.destination);
        o.start(t + i * 0.22);
        o.stop(t + i * 0.22 + 0.21);
      });
    } catch { /* trình duyệt chặn âm thanh: bỏ qua */ }
  }

  function notifyAlert(a) {
    if (isOffline(a)) return; // mất liên lạc: chỉ cập nhật số ở mục Mất liên lạc, không bật thông báo / tiếng
    const st = a.store_code ? storeLabel(a.store_code) : '';
    const host = a.hostname ? `${a.hostname}${st && st !== a.store_code ? ` (${st})` : ''}` : st;
    const title = `${(SEV[a.severity] || SEV.low)[1]} · ${KIND[a.kind] || a.kind}`;
    const body = [host, alertText(a)].filter(Boolean).join(' — ');
    toast(`${title}${body ? `: ${body}` : ''}`);
    const loud = SEV_RANK[a.severity] >= SEV_RANK.high;
    if (!notifyOn() || !loud) return;
    beep(a.severity === 'critical');
    if ('Notification' in window && Notification.permission === 'granted') {
      try {
        const n = new Notification(title, { body, tag: `scs-alert-${a.id}` });
        n.onclick = () => { window.focus(); location.hash = '#/canh-bao'; n.close(); };
      } catch { /* bỏ qua */ }
    }
  }

  let livePrev = null; // gói thông báo trước (so phần cảnh báo với phần dữ liệu trang)
  function onPulse(p) {
    const alertSig = [p.open_alerts, p.serious, p.critical, p.offline, p.pending, p.rules_pending, p.last_open, p.last_ack,
      p.last_change, p.handling_at].join('|');
    const prev = livePrev;
    livePrev = { alertSig, lan: p.lan_at || '', health: p.health_at || '' };
    if (prev && prev.alertSig === alertSig && !(p.changed || []).length) {
      // Cảnh báo không đổi: chỉ dữ liệu trang LAN / sức khỏe đổi — chỉ trang đang theo dõi dữ liệu đó tải lại.
      const lanChanged = prev.lan !== livePrev.lan, healthChanged = prev.health !== livePrev.health;
      if ((liveTopic === 'lan' && lanChanged) || (liveTopic === 'health' && healthChanged)) scheduleLive(false);
      return;
    }
    if (prev && prev.alertSig !== alertSig) liveDrawer = true;
    $('#nav-alerts').textContent = (p.open_alerts - (p.offline || 0) - (p.ip_mismatch || 0)) || '';
    $('#nav-offline').textContent = p.offline || '';
    ipPendingCount = p.ip_pending || 0;
    setPendingCount(p.pending);
    $('#nav-rules').textContent = p.rules_pending || '';
    const changed = p.changed || [];
    let urgent = false; // cảnh báo mới mở / vừa nâng mức: vẽ lại ngay, không chờ gom
    if (liveSeen === null) {
      liveSeen = new Map(changed.map((a) => [a.id, SEV_RANK[a.severity] || 0]));
    } else {
      for (const a of changed) {
        const rank = SEV_RANK[a.severity] || 0;
        const prev = liveSeen.get(a.id);
        liveSeen.set(a.id, Math.max(rank, prev || 0));
        // Chỉ báo cảnh báo mới hoặc vừa lên mức cao hơn (cảnh báo cũ lặp lại thì không báo nữa).
        if (prev === undefined || rank > prev) {
          notifyAlert(a);
          urgent = true;
        }
      }
    }
    scheduleLive(urgent);
  }

  // scheduleLive: tải lại trang đang xem khi có thay đổi, gom nhiều pulse liền nhau (tối đa 1 lần / giây);
  // urgent (cảnh báo mới mở / vừa nâng mức) thì tải ngay. Khung chi tiết máy đang mở thì tải lại cả dòng thời gian
  // của máy đó (người khác vừa xử lý / đóng sự cố thì nút "Xử lý…" mất ngay).
  //
  // Chỉ hoãn khi người xem ĐANG GÕ chữ (gõ trong 1,5 giây gần nhất), hoặc ô chữ đang có nội dung trên trang vẽ lại cả
  // trang (Chờ duyệt: ô mã siêu thị). Trước 02/12/2026 cứ có ô nhập / ô lọc / checkbox đang được chọn, hay đang mở
  // chi tiết máy / hộp thoại là hoãn tới khi rời đi — người thứ hai không thấy sự cố người kia vừa đóng.
  let liveTimer = null;
  let liveLast = 0;
  let livePending = false;
  let liveDrawer = false; // trạng thái cảnh báo đổi: dòng thời gian trong khung chi tiết máy cần tải lại
  let lastTyped = 0;
  const NOT_TEXT = new Set(['checkbox', 'radio', 'button', 'submit', 'reset', 'range', 'color', 'file']);
  const isTextField = (el) => !!el && (el.tagName === 'TEXTAREA' || (el.tagName === 'INPUT' && !NOT_TEXT.has(el.type)));
  document.addEventListener('input', (e) => { if (isTextField(e.target)) lastTyped = Date.now(); }, true);
  const liveBusy = () => {
    const el = document.activeElement;
    if (!isTextField(el)) return false;
    if (Date.now() - lastTyped < 1500) return true;
    return !!el.value && view.contains(el) && location.hash.startsWith('#/cho-duyet');
  };
  function flushLive() {
    if (!livePending) return;
    livePending = false;
    scheduleLive(false);
  }
  function scheduleLive(urgent) {
    if (!liveReload && !liveDrawer) return;
    if (urgent && liveTimer) { clearTimeout(liveTimer); liveTimer = null; }
    if (liveTimer) return;
    const wait = urgent ? 0 : Math.max(0, 1000 - (Date.now() - liveLast));
    liveTimer = setTimeout(() => {
      liveTimer = null;
      if (document.hidden) { livePending = true; return; }
      if (liveBusy()) { livePending = true; setTimeout(flushLive, 1600); return; } // gõ xong thì tải bù
      liveLast = Date.now();
      if (liveReload) liveReload();
      if (liveDrawer) {
        liveDrawer = false;
        if (tlCtx && $('#drawer').classList.contains('open') && $('#dev-timeline')) {
          loadTimeline(tlCtx.d, tlCtx.shown, tlCtx.shownChanges, tlCtx.reload);
        }
      }
    }, wait);
  }

  // swapView: thay vùng nội dung bằng phần tử mới (bỏ listener cũ) ngay trước khi vẽ lại, giữ vị trí cuộn.
  // Gọi rồi gán innerHTML trong cùng một lượt nên không nháy trang trắng.
  function swapView() {
    const y = window.scrollY;
    const fresh = view.cloneNode(false);
    view.replaceWith(fresh);
    view = fresh;
    requestAnimationFrame(() => window.scrollTo(0, y));
    return fresh;
  }
  const softSig = {}; // trang → dấu dữ liệu lần vẽ gần nhất (giống thì không vẽ lại)

  // Tải bù: hộp thoại đóng, rời ô nhập (chờ focus chuyển xong), tab hiện lại.
  $('#dialog').addEventListener('close', () => setTimeout(flushLive, 0));
  document.addEventListener('focusout', () => setTimeout(flushLive, 0));
  document.addEventListener('visibilitychange', () => { if (!document.hidden) flushLive(); });

  function startLive() {
    stopLive();
    if (!('EventSource' in window)) return;
    live = new EventSource('/admin/v1/stream');
    live.addEventListener('pulse', (e) => {
      try { onPulse(JSON.parse(e.data)); } catch { /* gói hỏng: bỏ qua */ }
    });
    live.addEventListener('logout', () => { stopLive(); showLogin('Phiên đăng nhập đã hết, hãy đăng nhập lại.'); });
    live.onerror = () => {
      // Trình duyệt tự nối lại khi mất mạng. Bị từ chối hẳn (hết phiên, server tắt luồng) thì thử lại sau 30 giây.
      if (live && live.readyState === EventSource.CLOSED) {
        stopLive();
        liveRetry = setTimeout(() => { fetchMe().then((m) => { if (m && !$('#app').hidden) startLive(); }); }, 30000);
      }
    };
  }

  function stopLive() {
    clearTimeout(liveRetry);
    if (live) live.close();
    live = null;
  }

  async function toggleNotify() {
    if (notifyOn()) {
      local.set(NOTIFY_KEY, '0');
      setNotifyButton();
      toast('Đã tắt thông báo và tiếng báo');
      return;
    }
    local.set(NOTIFY_KEY, '1');
    setNotifyButton();
    beep(false); // bấm nút là cho phép trình duyệt phát âm thanh
    if ('Notification' in window && Notification.permission === 'default') {
      try { await Notification.requestPermission(); } catch { /* bỏ qua */ }
    }
    const granted = 'Notification' in window && Notification.permission === 'granted';
    toast(granted ? 'Đã bật thông báo và tiếng báo cho cảnh báo mức cao, nghiêm trọng (mất liên lạc chỉ hiện số ở mục Mất liên lạc)'
      : 'Đã bật tiếng báo; trình duyệt chưa cho hiện thông báo hệ điều hành (xem quyền của trang)');
  }

  // ---------------------------------------------------------------- trang: Tổng quan
  async function pageOverview(soft) {
    setTitle('Tổng quan');
    liveReload = () => pageOverview(true);
    let page = view;
    soft = soft === true; // route() truyền tham số URL: không phải tải lại mềm
    if (!soft) page.innerHTML = '<p class="hint">Đang tải…</p>';
    let sum, alerts, allAlerts;
    try {
      // Ô đếm máy do server tính (không tải cả danh sách máy); mất liên lạc có menu riêng, không hiện ở đây.
      [sum, allAlerts] = await Promise.all([
        getJSON('/admin/v1/devices/summary'),
        getJSON('/admin/v1/alerts').then((j) => j.alerts),
      ]);
      alerts = allAlerts.filter((a) => !isOffline(a) && !isIPAlert(a)); // IP chưa khai báo: ở trang Chờ duyệt
    } catch (err) {
      if (page === view) showLoadError(page, err);
      return;
    }
    // Bộ rule cần ký: không tải được (kho chưa mở) thì bỏ qua, trang vẫn hiện.
    const [ruleList] = await Promise.all([getJSON('/admin/v1/rules').then((j) => j.entries).catch(() => []), loadStoreCache()]);
    if (page !== view) return;
    setPendingCount(sum.pending);
    setAlertCount(allAlerts);
    setRuleCount(ruleList);
    overviewDevices = sum;
    const sig = JSON.stringify([sum.approved, sum.stores, sum.pending,
      alerts.map((a) => [a.id, a.severity, a.occurrences, a.handling]), ruleList.map((e) => [e.name, e.version, e.status]),
      Object.values(storeCache).map((x) => [x.code, x.name])]);
    if (soft && sig === softSig.overview) return;
    softSig.overview = sig;
    if (soft) page = swapView();
    const toSign = ruleList.filter((e) => e.status === 'chua-ky' || e.status === 'can-ky-lai');

    const serious = alerts.filter((a) => a.severity === 'high' || a.severity === 'critical').length;

    page.innerHTML = `
      ${toSign.length ? `<div class="callout rule-notice">
        <strong>${fmtNum(toSign.length)} bộ rule cần duyệt và ký:</strong>
        ${toSign.slice(0, 5).map((e) => `<span class="mono">${esc(ruleKey(e))}</span>${e.status === 'can-ky-lai' ? ' (cần ký lại)' : ''}`).join(', ')}${toSign.length > 5 ? ', …' : ''}
        <a href="#/rule" class="btn btn-sm">Xem và duyệt</a></div>` : ''}
      <div class="grid-kpi">
        ${kpi('Máy đang hoạt động', fmtNum(sum.approved), `${fmtNum(sum.stores)} siêu thị`)}
        ${kpi('Chờ duyệt', fmtNum(sum.pending), 'yêu cầu đăng ký mới', sum.pending ? 'is-warn' : '')}
        ${kpi('Cảnh báo đang mở', fmtNum(alerts.length), `${fmtNum(serious)} mức cao / nghiêm trọng`, serious ? 'is-bad' : (alerts.length ? 'is-warn' : ''))}
      </div>

      <div class="grid-2">
        <div class="card">
          <div class="card-head"><h2>Cảnh báo mới</h2><div class="right"><a href="#/canh-bao" class="btn btn-sm">Xem tất cả</a></div></div>
          <ul class="list" id="ov-alerts">${alerts.slice(0, 6).map(alertItem).join('') || '<li><div class="grow empty">Không có cảnh báo đang mở.</div></li>'}</ul>
        </div>
        <div class="card srv" id="srv-card">${serverCard(lastStats, sum)}</div>
      </div>`;
    sizeMeters(page);
    const reloadOverview = () => { softSig.overview = ''; pageOverview(true); };
    const ul = $('#ov-alerts', page);
    ul.addEventListener('click', async (e) => {
      // Nút xử lý ngay trên khung (không phải mở máy rồi kéo xuống dòng thời gian).
      if (await alertAction(e.target, reloadOverview)) return;
      const li = e.target.closest('li[data-dev]');
      if (li && !e.target.closest('button')) openDeviceById(li.dataset.dev, reloadOverview);
    });
    ul.addEventListener('keydown', (e) => {
      const li = e.target.closest('li[data-dev]');
      if (e.key === 'Enter' && li && e.target === li) openDeviceById(li.dataset.dev, reloadOverview);
    });
    clearInterval(refreshTimer);
    refreshStats();
    refreshTimer = setInterval(refreshStats, 10000);
  }

  // ---------------------------------------------------------------- khung Server (chỉ xem)
  let lastStats = null;     // số liệu server lần gần nhất (vẽ lại trang không bị trống)
  let overviewDevices = null; // ô đếm máy (GET /admin/v1/devices/summary): máy đang hoạt động, máy gọi về 30 phút

  async function refreshStats() {
    const card = $('#srv-card'); if (!card) return;
    try {
      lastStats = await getJSON('/admin/v1/server/stats');
    } catch (err) {
      lastStats = { error: err.message };
    }
    const c = $('#srv-card'); if (c) { c.innerHTML = serverCard(lastStats, overviewDevices); sizeMeters(c); }
  }

  // Độ rộng thanh: đặt qua CSSOM (CSP chặn thuộc tính style viết trong HTML).
  function sizeMeters(el) {
    $$('.meter-bar span[data-p]', el).forEach((b) => { b.style.width = `${b.dataset.p}%`; });
  }

  const fmtBytes = (n) => {
    if (!(n >= 0)) return '—';
    const u = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return `${n >= 100 || i === 0 ? Math.round(n) : n.toFixed(1)} ${u[i]}`;
  };
  const fmtRate = (bps) => {
    if (!(bps >= 0)) return '—';
    const bits = bps * 8;
    if (bits < 1000) return `${Math.round(bits)} bit/s`;
    if (bits < 1e6) return `${(bits / 1e3).toFixed(1)} Kbit/s`;
    if (bits < 1e9) return `${(bits / 1e6).toFixed(1)} Mbit/s`;
    return `${(bits / 1e9).toFixed(2)} Gbit/s`;
  };
  const fmtUptime = (sec) => {
    if (!(sec > 0)) return '—';
    const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
    return d ? `${d} ngày ${h} giờ` : h ? `${h} giờ ${m} phút` : `${m} phút`;
  };
  const perMin = (v) => (v >= 10 ? fmtNum(Math.round(v)) : (Math.round(v * 10) / 10).toLocaleString('vi-VN'));

  // meter: thanh phần trăm, đổi màu từ 70% / 90%.
  function meter(label, pct, value, note) {
    const has = pct >= 0;
    const p = has ? Math.min(100, Math.max(0, pct)) : 0;
    const cls = !has ? '' : p >= 90 ? 'is-bad' : p >= 70 ? 'is-warn' : 'is-ok';
    return `<div class="meter ${cls}">
      <div class="meter-top"><span class="meter-label">${esc(label)}</span><span class="meter-val">${esc(value)}</span></div>
      <div class="meter-bar" role="img" aria-label="${esc(label)} ${has ? Math.round(p) + '%' : 'không rõ'}"><span data-p="${p.toFixed(1)}"></span></div>
      ${note ? `<div class="meter-note">${esc(note)}</div>` : ''}</div>`;
  }

  function stat(label, value, note) {
    return `<div class="srv-stat"><span class="label">${esc(label)}</span><span class="value">${esc(value)}</span>${note ? `<span class="note">${esc(note)}</span>` : ''}</div>`;
  }

  function serverCard(j, sum) {
    const head = (sub) => `<div class="card-head"><h2>Server</h2><span class="sub">${sub}</span>${routeOK('bao-cao') ? '<div class="right"><a href="#/bao-cao" class="btn btn-sm">Báo cáo</a></div>' : ''}</div>`;
    if (!j) return `${head('Đang tải…')}<p class="hint srv-pad">Đang lấy số liệu…</p>`;
    if (j.error) return `${head('Chỉ xem')}<p class="hint srv-pad">Không lấy được số liệu server: ${esc(j.error)}</p>`;
    const st = j.stats, h = st.host, n = st.net, c = st.scs;
    const memUsed = h.mem_total ? h.mem_total - h.mem_avail : -1;
    const diskUsed = h.disk_total ? h.disk_total - h.disk_free : -1;
    const now = Date.now();
    const recent = (sum && sum.recent) || 0;
    const since = n.today_since ? new Date(n.today_since) : null;
    const todayLbl = since && (since.getHours() || since.getMinutes()) ? `từ ${since.toLocaleTimeString('vi-VN', { hour: '2-digit', minute: '2-digit' })}` : 'hôm nay';
    const ifaces = (n.ifaces || []).map((i) => `
      <div class="srv-if">
        <div class="srv-if-head"><span class="mono strong">${esc(i.name)}</span><span class="mono sub">${esc((i.addrs || []).join(', ') || 'không có IPv4')}</span></div>
        <div class="srv-if-rates">
          <span title="Đang nhận">↓ ${esc(fmtRate(i.rx_bps))}</span><span title="Đang gửi">↑ ${esc(fmtRate(i.tx_bps))}</span>
        </div>
        <div class="srv-if-today">${esc(todayLbl)}: nhận ${esc(fmtBytes(i.rx_today))} · gửi ${esc(fmtBytes(i.tx_today))}</div>
      </div>`).join('') || `<p class="hint">${h.linux ? 'Không thấy card mạng.' : 'Chỉ đọc được trên Linux.'}</p>`;
    const load = h.load ? `tải ${h.load.map((x) => x.toFixed(2)).join(' · ')} · ${h.cpus} lõi` : `${h.cpus} lõi`;
    return `${head(`${esc(h.name || '')} · máy chạy ${esc(fmtUptime(h.uptime_s))} · tự cập nhật 10 giây · chỉ xem`)}
      <div class="srv-body">
        <section class="srv-sec">
          <h3>Mạng</h3>
          ${ifaces}
          <div class="srv-row">${stat('Kết nối agent đang mở', c.ingest_here ? fmtNum(n.ingest_conns) : '—', 'cổng 6222 · mỗi agent chỉ mở vài giây khi gọi về, hay là 0')}</div>
        </section>
        <section class="srv-sec">
          <h3>Tài nguyên máy</h3>
          ${meter('CPU', h.cpu_pct ?? -1, h.cpu_pct != null ? `${Math.round(h.cpu_pct)}%` : '—', load)}
          ${meter('RAM', memUsed >= 0 ? (100 * memUsed) / h.mem_total : -1, memUsed >= 0 ? `${fmtBytes(memUsed)} / ${fmtBytes(h.mem_total)}` : '—')}
          ${meter('Ổ đĩa dữ liệu', diskUsed >= 0 ? (100 * diskUsed) / h.disk_total : -1, diskUsed >= 0 ? `${fmtBytes(diskUsed)} / ${fmtBytes(h.disk_total)}` : '—', h.disk_path ? `còn trống ${fmtBytes(h.disk_free)} · ${h.disk_path}` : '')}
        </section>
        <section class="srv-sec">
          <h3>Hoạt động SCS</h3>
          <div class="srv-grid">
            ${stat('Heartbeat / phút', c.ingest_here ? perMin(c.heartbeats_min) : '—')}
            ${stat('Sự kiện log / phút', c.ingest_here ? perMin(c.log_events_min) : '—')}
            ${stat('Máy gọi về 30 phút', `${fmtNum(recent)} / ${fmtNum((sum && sum.approved) || 0)}`)}
            ${stat('RAM scs-server', fmtBytes(c.rss || -1))}
            ${stat('Dung lượng DB', j.db_size >= 0 ? fmtBytes(j.db_size) : '—')}
            ${stat('scs-server chạy', fmtUptime((now - new Date(c.started).getTime()) / 1000))}
          </div>
          ${c.ingest_here ? '' : '<p class="hint">Cổng agent chạy ở tiến trình khác: không có số heartbeat / kết nối.</p>'}
        </section>
      </div>${certWarn(j.certs)}`;
  }

  // Chứng chỉ của server: nhắc gia hạn (còn dưới 60 ngày) — log server chỉ cảnh báo khi còn dưới 7 ngày.
  const CERT_WARN_DAYS = 60;
  const certDays = (c) => (c.not_after ? Math.floor((new Date(c.not_after).getTime() - Date.now()) / 86400000) : null);
  function certPill(c) {
    const d = certDays(c);
    if (d == null) return pill(['pill-bad', c.error || 'Không đọc được']);
    if (d < 0) return pill(['pill-bad', 'Đã hết hạn']);
    if (d < 14) return pill(['pill-bad', `Còn ${d} ngày`]);
    if (d < CERT_WARN_DAYS) return pill(['pill-warn', `Còn ${d} ngày`]);
    return pill(['pill-ok', `Còn ${fmtNum(d)} ngày`]);
  }
  function certWarn(certs) {
    const bad = (certs || []).filter((c) => { const d = certDays(c); return d == null || d < CERT_WARN_DAYS; });
    if (!bad.length) return '';
    return `<div class="callout srv-pad">${bad.map((c) => `${certPill(c)} ${esc(c.name)}`).join('<br>')}
      — gia hạn bằng menu server mục 7 (cấp lại chứng chỉ). Xem trang <a href="#/he-thong">Hệ thống</a>.</div>`;
  }
  function certCard(certs) {
    const rows = (certs || []).map((c) => `<tr><td class="strong">${esc(c.name)}</td>
      <td>${c.not_after ? esc(new Date(c.not_after).toLocaleDateString('vi-VN')) : '—'}</td><td>${certPill(c)}</td>
      <td class="hide-sm mono">${esc(c.file)}</td></tr>`).join('');
    return `<div class="card-head"><h2>Chứng chỉ</h2><span class="sub">Nhắc khi còn dưới ${CERT_WARN_DAYS} ngày. Chứng chỉ server: gia hạn bằng menu mục 7, agent không phải làm gì; CA hết hạn thì mọi agent phải cài lại.</span></div>
      <div class="table-wrap"><table><thead><tr><th>Chứng chỉ</th><th>Hết hạn</th><th>Còn lại</th><th class="hide-sm">File</th></tr></thead>
      <tbody>${rows || '<tr><td colspan="4" class="empty">Server chạy không có chứng chỉ (bản dev).</td></tr>'}</tbody></table></div>`;
  }

  function kpi(label, value, meta, cls = '') {
    return `<div class="card kpi ${cls}"><span class="label">${esc(label)}</span><span class="value">${esc(value)}</span><span class="meta">${esc(meta)}</span></div>`;
  }

  function alertItem(a) {
    const click = a.device_id ? ` class="clickable" data-dev="${esc(a.device_id)}" tabindex="0" title="Bấm để xem tình trạng máy"` : '';
    return `<li${click}>${pill(SEV[a.severity] || SEV.low)}<div class="grow"><div class="title">${esc(KIND[a.kind] || a.kind)} ${handlingPill(a)} · <span class="mono">${esc(a.hostname || (a.store_code ? storeLabel(a.store_code) : '—'))}</span>${a.hostname && storeCache[a.store_code]?.name ? `<span class="store-tag">${esc(storeLabel(a.store_code))}</span>` : ''}</div><div class="reasons">${reasonsHTML(a, 2)}</div>
      <div class="item-actions">${alertButtons(a)}</div></div><span class="time">${esc(ago(new Date(a.last_at)))}</span></li>`;
  }

  // alertButtons: nút xử lý một cảnh báo (dùng chung trang Cảnh báo, Mất liên lạc và khung Cảnh báo mới).
  // Sự cố từ log có giai đoạn: "Xử lý…" (chọn trạng thái) + "Xác nhận sự cố" (đóng nhanh, không hỏi lại).
  function alertButtons(a) {
    if (a.acked_at) return `<span class="sub">${a.kind === 'event' ? 'Đã đóng' : 'Đã xác nhận'} · ${esc(a.acked_by)}</span>`;
    if (a.kind === 'event' && a.period_id) {
      return `<button type="button" class="btn btn-sm btn-primary" data-handle="${a.period_id}" data-cur="${esc(a.handling || '')}"${adminOnly(LV.incidents)}>Xử lý…</button>
        <button type="button" class="btn btn-sm" data-confirm-inc="${a.period_id}"${adminOnly(LV.incidents)}>Xác nhận sự cố</button>`;
    }
    return `<button type="button" class="btn btn-sm${a.kind === 'event' ? ' btn-primary' : ''}" data-ack="${a.id}" data-kind="${esc(a.kind)}"${adminOnly(LV.incidents)}>${a.kind === 'event' ? 'Đã xử lý' : 'Xác nhận'}</button>`;
  }

  // alertAction: bấm một nút của alertButtons (true = đã xử lý cú bấm). Xác nhận nhanh không hỏi lại.
  async function alertAction(target, reload) {
    const hb = target.closest('[data-handle], [data-confirm-inc]');
    if (hb) {
      if (hb.disabled) return true;
      hb.disabled = true;
      const done = hb.dataset.handle ? await handleIncident(hb.dataset.handle, hb.dataset.cur) : await confirmIncident(hb.dataset.confirmInc);
      if (done) reload(); else hb.disabled = false;
      return true;
    }
    const b = target.closest('[data-ack]');
    if (!b) return false;
    if (b.disabled) return true;
    b.disabled = true;
    try {
      await postJSON(`/admin/v1/alerts/${b.dataset.ack}/ack`);
      toast(b.dataset.kind === 'event' ? 'Đã đóng sự cố' : 'Đã xác nhận cảnh báo');
      refreshAlertCount();
      reload();
    } catch (err) {
      b.disabled = false;
      toast(`Không xác nhận được: ${err.message}`);
    }
    return true;
  }

  // ---------------------------------------------------------------- trang: Báo cáo server
  // Lịch sử thông số server (ghi mỗi phút): CPU, RAM, ổ đĩa, băng thông mạng, heartbeat. Xuất CSV, in / lưu PDF.
  const RP_ROWS = 20; // bảng Chi tiết trang Báo cáo server: 20 dòng mới nhất (đủ trong file xuất)
  const STEP_NAME = { 60: 'phút', 600: '10 phút', 3600: 'giờ', 86400: 'ngày' };
  const dayStr = (d) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
  const pctTxt = (v) => (v == null ? '—' : `${(Math.round(v * 10) / 10).toLocaleString('vi-VN')}%`);

  // lineChart: biểu đồ đường SVG đơn giản (không thư viện ngoài). series: [{label, cls, pts: [[ms, v|null]]}].
  function lineChart(series, opt) {
    const W = 760, H = 210, L = 52, R = 12, T = 12, B = 28;
    const x0 = opt.from, x1 = opt.to;
    let yMax = opt.yMax || 0;
    series.forEach((s) => s.pts.forEach(([, v]) => { if (v != null && v > yMax) yMax = v; }));
    if (!opt.yMax) yMax = yMax > 0 ? yMax * 1.15 : 1;
    const X = (t) => L + ((t - x0) / Math.max(1, x1 - x0)) * (W - L - R);
    const Y = (v) => T + (1 - v / yMax) * (H - T - B);
    const grid = [0, 0.25, 0.5, 0.75, 1].map((f) => {
      const v = yMax * f, y = Y(v).toFixed(1);
      return `<line class="ch-grid" x1="${L}" x2="${W - R}" y1="${y}" y2="${y}"/><text class="ch-ax" x="${L - 6}" y="${(+y + 3.5).toFixed(1)}" text-anchor="end">${esc(opt.fmt(v))}</text>`;
    }).join('');
    const span = x1 - x0, nT = 6;
    const ticks = Array.from({ length: nT + 1 }, (_, i) => x0 + (span * i) / nT).map((t) => {
      const d = new Date(t);
      const lbl = span > 3 * 86400000 ? `${d.getDate()}/${d.getMonth() + 1}` : `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
      return `<text class="ch-ax" x="${X(t).toFixed(1)}" y="${H - 8}" text-anchor="middle">${esc(lbl)}</text>`;
    }).join('');
    const lines = series.map((s) => {
      // ngắt đường khi thiếu số liệu (server tắt)
      let d = '', pen = false;
      s.pts.forEach(([t, v]) => {
        if (v == null) { pen = false; return; }
        d += `${pen ? 'L' : 'M'}${X(t).toFixed(1)} ${Y(v).toFixed(1)}`;
        pen = true;
      });
      return `<path class="ch-line ${s.cls}" d="${d}"/>`;
    }).join('');
    const legend = series.map((s) => `<span class="ch-key ${s.cls}">${esc(s.label)}</span>`).join('');
    return `<div class="chart"><div class="ch-head"><h3>${esc(opt.title)}</h3><div class="ch-legend">${legend}</div></div>
      <svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(opt.title)}">${grid}${ticks}${lines}</svg></div>`;
  }

  // ---------------------------------------------------------------- trang: Báo cáo sự cố
  // Sự cố (giai đoạn cảnh báo từ log) và mất liên lạc BẮT ĐẦU trong kỳ: số lượng theo ngày / giờ, mức, cách đóng,
  // thời gian xử lý, siêu thị / máy / rule gặp nhiều nhất. Xuất Excel / CSV (đủ mọi sự cố), in / lưu PDF.
  const INC_KIND = { alert: 'Sự cố (log)', offline: 'Mất liên lạc' };
  const fmtMin = (m) => (m == null ? '—' : fmtDur(m * 60000));

  async function pageIncidents() {
    setTitle('Báo cáo sự cố');
    const page = view;
    const now = new Date();
    const st = { preset: '7d', from: '', to: '' };
    page.innerHTML = `
      <div class="card report-ctl no-print">
        <div class="toolbar">
          <div class="seg" id="ir-preset">
            <button type="button" data-p="24h">24 giờ</button><button type="button" data-p="7d" class="on">7 ngày</button>
            <button type="button" data-p="30d">30 ngày</button><button type="button" data-p="90d">90 ngày</button></div>
          <label class="inline">Từ <input type="date" id="ir-from"></label>
          <label class="inline">Đến <input type="date" id="ir-to" value="${dayStr(now)}"></label>
          <div class="right">
            <a class="btn btn-sm" id="ir-xlsx" download>Xuất Excel (.xlsx)</a>
            <a class="btn btn-sm" id="ir-csv" download>Xuất CSV</a>
            <button type="button" class="btn btn-sm btn-primary" id="ir-print">In / Lưu PDF</button></div>
        </div>
        <p class="hint rp-pad">Tính các sự cố (cảnh báo từ log) và lần mất liên lạc <b>bắt đầu</b> trong kỳ. Sức khỏe máy không tính (chỉ để tham khảo).
          Giờ theo giờ của máy server. Bảng chi tiết hiện 20 sự cố mới nhất; file Excel / CSV có đủ.</p>
      </div>
      <div id="ir-body"><p class="hint">Đang tải…</p></div>`;

    const query = () => {
      const p = new URLSearchParams();
      if (st.preset) {
        const h = { '24h': 24, '7d': 168, '30d': 720, '90d': 2160 }[st.preset];
        const to = new Date(), from = new Date(to.getTime() - h * 3600000);
        p.set('from', from.toISOString()); p.set('to', to.toISOString());
      } else {
        if (st.from) p.set('from', st.from);
        if (st.to) p.set('to', st.to);
      }
      return p.toString();
    };
    const topTable = (title, items, keyLabel, labelFn) => `<div class="card">
        <div class="card-head"><h2>${esc(title)}</h2></div>
        <div class="table-wrap"><table class="rp-table"><thead><tr><th>${esc(keyLabel)}</th><th class="num">Số sự cố</th><th class="num">Số sự kiện</th></tr></thead>
          <tbody>${items.map((x) => `<tr><td>${labelFn(x)}</td><td class="num">${fmtNum(x.count)}</td><td class="num">${x.events ? fmtNum(x.events) : '—'}</td></tr>`).join('')
            || '<tr><td colspan="3" class="empty">Không có.</td></tr>'}</tbody></table></div></div>`;

    const load = async () => {
      const q = query();
      $('#ir-csv').href = `/admin/v1/incidents/report.csv?${q}`;
      $('#ir-xlsx').href = `/admin/v1/incidents/report.xlsx?${q}`;
      let j;
      try { j = await getJSON(`/admin/v1/incidents/report?${q}`); } catch (err) { if (page === view) showLoadError($('#ir-body'), err); return; }
      if (page !== view) return;
      const sm = j.summary, from = new Date(j.from), to = new Date(j.to);
      const fmtD = (d) => d.toLocaleString('vi-VN', { hour: '2-digit', minute: '2-digit', day: '2-digit', month: '2-digit', year: 'numeric' });
      const sev = sm.severity || {}, closed = sm.closed || {};
      const pts = (f) => (j.series || []).map((b) => [new Date(b.at).getTime(), f(b)]);
      const unit = j.step_s >= 86400 ? 'ngày' : 'giờ';
      const ruleLabel = (r) => `<span class="mono">${esc(r.key)}</span>${r.label ? ` <span class="sub">${esc(r.label)}</span>` : ''}`;
      $('#ir-body').innerHTML = `
        <div class="card report-head">
          <h2>Báo cáo sự cố</h2>
          <p>Từ <b>${esc(fmtD(from))}</b> đến <b>${esc(fmtD(to))}</b> · ${fmtNum(sm.total)} sự cố ở ${fmtNum(sm.devices)} máy, ${fmtNum(sm.stores)} siêu thị
            ${j.truncated ? ' · <b>quá nhiều, chỉ tính 20.000 sự cố mới nhất</b>' : ''}</p>
        </div>
        <div class="grid-kpi rp-kpi">
          ${kpi('Sự cố', fmtNum(sm.total), `${fmtNum(sm.alerts)} sự cố log · ${fmtNum(sm.offline)} mất liên lạc`)}
          ${kpi('Nghiêm trọng', fmtNum(sev.critical || 0), `${fmtNum(sev.high || 0)} mức cao · ${fmtNum(sev.medium || 0)} trung bình`, sev.critical ? 'is-bad' : sev.high ? 'is-warn' : '')}
          ${kpi('Đang mở', fmtNum(sm.open), `${fmtNum((sm.handling || {}).waiting_info || 0)} chờ thông tin · ${fmtNum((sm.handling || {}).reported || 0)} đã gửi report`, sm.open ? 'is-warn' : '')}
          ${kpi('Cách đóng', fmtNum(closed.admin || 0), `admin đóng: ${fmtNum(closed.fixed || 0)} đã xử lý · ${fmtNum(closed.confirmed || 0)} xác nhận sự cố · ${fmtNum(closed.auto || 0)} tự đóng · ${fmtNum(closed.system || 0)} hệ thống đóng`)}
          ${kpi('Thời gian tới khi đóng', fmtMin(sm.avg_minutes), `trung bình · trung vị ${fmtMin(sm.median_minutes)} · lâu nhất ${fmtMin(sm.max_minutes)}`)}
        </div>
        ${sm.total ? `<div class="card rp-charts rp-one">
          ${lineChart([{ label: 'Sự cố (log)', cls: 's2', pts: pts((b) => b.alerts) }, { label: 'Mất liên lạc', cls: 's1', pts: pts((b) => b.offline) }],
            { title: `Số sự cố bắt đầu mỗi ${unit}`, from: from.getTime(), to: to.getTime(), fmt: (v) => fmtNum(Math.round(v)) })}
        </div>
        <div class="grid-2">
          ${topTable('Siêu thị nhiều sự cố nhất', j.top_stores || [], 'Siêu thị', (x) => esc(storeLabel(x.key)))}
          ${topTable('Máy nhiều sự cố nhất', j.top_devices || [], 'Máy', (x) => `<span class="mono">${esc(x.key)}</span>`)}
        </div>
        ${topTable('Rule gây sự cố nhiều nhất', j.top_rules || [], 'Rule', ruleLabel)}
        <div class="card">
          <div class="card-head"><h2>Chi tiết</h2><span class="sub">${sm.total > j.rows.length ? `${j.rows.length} / ${fmtNum(sm.total)} sự cố mới nhất — đủ trong file Excel / CSV` : `${fmtNum(sm.total)} sự cố`}</span></div>
          <div class="table-wrap"><table class="rp-table">
            <thead><tr><th>Bắt đầu</th><th>Máy</th><th>Loại / mức</th><th>Rule chính</th><th class="num">Sự kiện</th><th>Kết thúc</th><th class="hide-sm">Xử lý</th></tr></thead>
            <tbody>${j.rows.map((r) => {
              const main = Object.entries(r.rules || {}).sort((a, b) => b[1].count - a[1].count)[0];
              return `<tr class="clickable" data-dev="${esc(r.device_id)}">
                <td class="mono">${esc(fmtD(new Date(r.started_at)))}</td>
                <td><span class="mono">${esc(r.hostname)}</span><span class="sub">${esc(r.store_code ? storeLabel(r.store_code) : '')}</span></td>
                <td>${esc(INC_KIND[r.kind] || r.kind)}${r.severity ? ` ${pill(SEV[r.severity] || SEV.low)}` : ''}</td>
                <td>${main ? `<span class="mono">${esc(main[0])}</span>${(r.titles || {})[main[0]] ? `<span class="sub">${esc(r.titles[main[0]])}</span>` : ''}` : '—'}</td>
                <td class="num">${fmtNum(r.events)}</td>
                <td>${r.ended_at ? `${esc(fmtD(new Date(r.ended_at)))}<span class="sub">sau ${esc(fmtDur(new Date(r.ended_at) - new Date(r.started_at)))}</span>` : '<strong>đang mở</strong>'}</td>
                <td class="hide-sm">${r.ended_at ? esc(closedText(r.closed_by || '', r.resolution)) : handlingPill(r)}${(r.ended_at ? r.note : r.handling_note) ? `<span class="sub">${esc(r.ended_at ? r.note : r.handling_note)}</span>` : ''}</td></tr>`;
            }).join('')}</tbody></table></div>
        </div>` : '<div class="card soon"><p>Không có sự cố nào bắt đầu trong khoảng này.</p></div>'}
        <p class="hint print-only">In lúc ${esc(fmtD(new Date()))} từ web quản trị SCS-System.</p>`;
      $$('tr[data-dev]', $('#ir-body')).forEach((tr) => tr.addEventListener('click', () => openDeviceById(tr.dataset.dev, load)));
    };

    $('#ir-preset').addEventListener('click', (e) => {
      const b = e.target.closest('[data-p]'); if (!b) return;
      st.preset = b.dataset.p;
      $$('#ir-preset button').forEach((x) => x.classList.toggle('on', x === b));
      load();
    });
    const custom = () => {
      st.preset = '';
      st.from = $('#ir-from').value; st.to = $('#ir-to').value;
      $$('#ir-preset button').forEach((x) => x.classList.remove('on'));
      if (st.from && st.to) load();
    };
    $('#ir-from').addEventListener('change', custom);
    $('#ir-to').addEventListener('change', custom);
    $('#ir-print').addEventListener('click', () => window.print());
    await loadStoreCache();
    await load();
    liveReload = () => { if (st.preset) load(); };
  }

  async function pageReport() {
    setTitle('Báo cáo server');
    const page = view;
    const now = new Date();
    const st = { preset: '24h', from: '', to: '', step: '' };
    page.innerHTML = `
      <div class="card report-ctl no-print">
        <div class="toolbar">
          <div class="seg" id="rp-preset">
            <button type="button" data-p="24h" class="on">24 giờ</button><button type="button" data-p="7d">7 ngày</button>
            <button type="button" data-p="30d">30 ngày</button><button type="button" data-p="90d">90 ngày</button></div>
          <label class="inline">Từ <input type="date" id="rp-from"></label>
          <label class="inline">Đến <input type="date" id="rp-to" value="${dayStr(now)}"></label>
          <label class="inline">Gom theo <select id="rp-step"><option value="">Tự động</option><option value="10min">10 phút</option>
            <option value="hour">Giờ</option><option value="day">Ngày</option></select></label>
          <div class="right">
            <a class="btn btn-sm" id="rp-xlsx" download>Xuất Excel (.xlsx)</a>
            <a class="btn btn-sm" id="rp-csv" download>Xuất CSV</a>
            <button type="button" class="btn btn-sm btn-primary" id="rp-print">In / Lưu PDF</button></div>
        </div>
        <p class="hint rp-pad">Server ghi số liệu mỗi phút và giữ 90 ngày (<code>SCS_METRICS_KEEP</code>). Giờ theo giờ của máy server.</p>
      </div>
      <div id="rp-body"><p class="hint">Đang tải…</p></div>`;

    const query = () => {
      const p = new URLSearchParams();
      if (st.preset) {
        const h = { '24h': 24, '7d': 168, '30d': 720, '90d': 2160 }[st.preset];
        const to = new Date(), from = new Date(to.getTime() - h * 3600000);
        p.set('from', from.toISOString()); p.set('to', to.toISOString());
        p.set('step', st.step || (h <= 24 ? '10min' : h <= 720 ? 'hour' : 'day'));
      } else {
        if (st.from) p.set('from', st.from);
        if (st.to) p.set('to', st.to);
        p.set('step', st.step || 'hour');
      }
      return p.toString();
    };

    const load = async () => {
      const q = query();
      $('#rp-csv').href = `/admin/v1/server/report.csv?${q}`;
      $('#rp-xlsx').href = `/admin/v1/server/report.xlsx?${q}`;
      let j;
      try { j = await getJSON(`/admin/v1/server/report?${q}`); } catch (err) { if (page === view) showLoadError($('#rp-body'), err); return; }
      if (page !== view) return;
      const sm = j.summary, rows = j.rows, from = new Date(j.from), to = new Date(j.to);
      const cover = j.summary.expected_minutes ? Math.min(100, (100 * sm.minutes) / sm.expected_minutes) : 0;
      const pts = (f) => rows.map((r) => [new Date(r.at).getTime(), f(r)]);
      const rate = (b, r) => (r.minutes ? (b * 8) / (r.minutes * 60) / 1e6 : null); // Mbit/s trung bình
      const fmtD = (d) => d.toLocaleString('vi-VN', { hour: '2-digit', minute: '2-digit', day: '2-digit', month: '2-digit', year: 'numeric' });
      const mbps = (bps) => `${((bps * 8) / 1e6).toLocaleString('vi-VN', { maximumFractionDigits: 2 })} Mbit/s`;
      const diskGrow = sm.disk_end && sm.disk_start ? sm.disk_end - sm.disk_start : null;
      $('#rp-body').innerHTML = `
        <div class="card report-head">
          <h2>Báo cáo vận hành server ${esc(j.host || '')}</h2>
          <p>Từ <b>${esc(fmtD(from))}</b> đến <b>${esc(fmtD(to))}</b> · gom theo ${esc(STEP_NAME[j.step_s] || '')} ·
            có số liệu ${esc(pctTxt(cover))} thời gian${cover < 95 && sm.expected_minutes ? ' (phần thiếu = server tắt / khởi động lại / chưa bật ghi)' : ''}</p>
        </div>
        ${rows.length ? '' : '<div class="card soon"><p>Chưa có số liệu trong khoảng này. Server ghi mỗi phút kể từ bản cập nhật có trang này.</p></div>'}
        <div class="grid-kpi rp-kpi">
          ${kpi('CPU', pctTxt(sm.cpu_avg), `trung bình · đỉnh ${pctTxt(sm.cpu_max)}`, sm.cpu_max >= 90 ? 'is-bad' : sm.cpu_max >= 70 ? 'is-warn' : '')}
          ${kpi('RAM', pctTxt(sm.mem_pct_avg), `trung bình · đỉnh ${pctTxt(sm.mem_pct_max)} của ${fmtBytes(sm.mem_total)}`, sm.mem_pct_max >= 90 ? 'is-bad' : sm.mem_pct_max >= 70 ? 'is-warn' : '')}
          ${kpi('Ổ đĩa dữ liệu', sm.disk_end ? `${fmtBytes(sm.disk_end)} / ${fmtBytes(sm.disk_total)}` : '—', diskGrow != null ? `tăng ${fmtBytes(Math.max(0, diskGrow))} trong kỳ` : '', sm.disk_total && sm.disk_end / sm.disk_total >= 0.9 ? 'is-bad' : '')}
          ${kpi('Mạng nhận', fmtBytes(sm.rx_bytes), `TB ${mbps(sm.rx_avg_bps)} · đỉnh ${mbps(sm.rx_peak_bps)}`)}
          ${kpi('Mạng gửi', fmtBytes(sm.tx_bytes), `TB ${mbps(sm.tx_avg_bps)} · đỉnh ${mbps(sm.tx_peak_bps)}`)}
          ${kpi('Heartbeat', fmtNum(sm.heartbeats), `${fmtNum(sm.log_events)} sự kiện log · tối đa ${fmtNum(sm.conns_max)} kết nối agent`)}
          ${kpi('Dung lượng DB', sm.db_end ? fmtBytes(sm.db_end) : '—', sm.db_start && sm.db_end ? `đầu kỳ ${fmtBytes(sm.db_start)}` : '')}
          ${kpi('RAM scs-server', sm.rss_max ? fmtBytes(sm.rss_max) : '—', 'cao nhất trong kỳ')}
        </div>
        ${rows.length ? `<div class="card rp-charts">
          ${lineChart([{ label: 'CPU trung bình', cls: 's1', pts: pts((r) => r.cpu_avg) }, { label: 'CPU đỉnh', cls: 's2', pts: pts((r) => r.cpu_max) }],
            { title: 'CPU (%)', from: from.getTime(), to: to.getTime(), yMax: 100, fmt: (v) => `${Math.round(v)}%` })}
          ${lineChart([{ label: 'RAM trung bình', cls: 's1', pts: pts((r) => r.mem_pct_avg) }, { label: 'RAM đỉnh', cls: 's2', pts: pts((r) => r.mem_pct_max) }],
            { title: 'RAM (%)', from: from.getTime(), to: to.getTime(), yMax: 100, fmt: (v) => `${Math.round(v)}%` })}
          ${lineChart([{ label: 'Nhận (TB)', cls: 's1', pts: pts((r) => rate(r.rx_bytes, r)) }, { label: 'Gửi (TB)', cls: 's3', pts: pts((r) => rate(r.tx_bytes, r)) },
            { label: 'Nhận (đỉnh)', cls: 's2', pts: pts((r) => (r.minutes ? (r.rx_peak_bps * 8) / 1e6 : null)) }],
            { title: 'Băng thông mạng (Mbit/s)', from: from.getTime(), to: to.getTime(), fmt: (v) => (v >= 10 ? Math.round(v) : (Math.round(v * 100) / 100)).toLocaleString('vi-VN') })}
          ${lineChart([{ label: 'Heartbeat', cls: 's1', pts: pts((r) => r.heartbeats) }],
            { title: `Heartbeat mỗi ${STEP_NAME[j.step_s] || 'khoảng'}`, from: from.getTime(), to: to.getTime(), fmt: (v) => fmtNum(Math.round(v)) })}
        </div>
        <div class="card">
          <div class="card-head"><h2>Chi tiết</h2><span class="sub">${rows.length > RP_ROWS ? `${RP_ROWS} / ${fmtNum(rows.length)} dòng mới nhất — đủ trong file Excel / CSV` : `${fmtNum(rows.length)} dòng`}</span></div>
          <div class="table-wrap"><table class="rp-table">
            <thead><tr><th>Thời điểm</th><th class="num">CPU TB / đỉnh</th><th class="num">RAM TB / đỉnh</th><th class="num">Ổ đĩa</th>
              <th class="num">Nhận</th><th class="num">Gửi</th><th class="num">Đỉnh nhận</th><th class="num">Heartbeat</th><th class="num hide-sm">Phút có số liệu</th></tr></thead>
            <tbody>${rows.slice(-RP_ROWS).reverse().map((r) => `<tr>
              <td class="mono">${esc(j.step_s >= 86400 ? new Date(r.at).toLocaleDateString('vi-VN') : fmtD(new Date(r.at)))}</td>
              <td class="num">${esc(pctTxt(r.cpu_avg))} / ${esc(pctTxt(r.cpu_max))}</td>
              <td class="num">${esc(pctTxt(r.mem_pct_avg))} / ${esc(pctTxt(r.mem_pct_max))}</td>
              <td class="num">${r.disk_used ? esc(fmtBytes(r.disk_used)) : '—'}</td>
              <td class="num">${esc(fmtBytes(r.rx_bytes))}</td><td class="num">${esc(fmtBytes(r.tx_bytes))}</td>
              <td class="num">${esc(mbps(r.rx_peak_bps))}</td><td class="num">${fmtNum(r.heartbeats)}</td>
              <td class="num hide-sm">${fmtNum(r.minutes)}</td></tr>`).join('')}</tbody></table></div>
        </div>` : ''}
        <p class="hint print-only">In lúc ${esc(fmtD(new Date()))} từ web quản trị SCS-System.</p>`;
    };

    $('#rp-preset').addEventListener('click', (e) => {
      const b = e.target.closest('[data-p]'); if (!b) return;
      st.preset = b.dataset.p;
      $$('#rp-preset button').forEach((x) => x.classList.toggle('on', x === b));
      load();
    });
    const custom = () => {
      st.preset = '';
      st.from = $('#rp-from').value; st.to = $('#rp-to').value;
      $$('#rp-preset button').forEach((x) => x.classList.remove('on'));
      if (st.from && st.to) load();
    };
    $('#rp-from').addEventListener('change', custom);
    $('#rp-to').addEventListener('change', custom);
    $('#rp-step').addEventListener('change', (e) => { st.step = e.target.value; load(); });
    $('#rp-print').addEventListener('click', () => window.print());
    await load();
    refreshTimer = setInterval(() => { if (st.preset === '24h') load(); }, 60000); // 24 giờ gần nhất: tự cập nhật mỗi phút
  }


  // ---------------------------------------------------------------- sức khỏe máy (agent gửi trạng thái máy)
  // health = { level: ok | warn | bad, issues: [{code, severity, text}] } do server tính; null = agent chưa gửi.
  // Sức khỏe TÁCH khỏi cảnh báo: không tô viền siêu thị, không vào trang Cảnh báo — chỉ cột Sức khỏe, ô lọc,
  // thẻ Tình trạng máy và ô đếm ở Tổng quan.
  // Chỉ để tham khảo, không chấm mức: máy có ghi nhận (note) hoặc không (ok). Bản cũ lưu warn / bad → coi như có ghi nhận.
  const HEALTH_TXT = { ok: ['pill-ok', 'Không có ghi nhận'], note: ['pill-info', 'Tham khảo'] };
  const normHealth = (h) => (h && Array.isArray(h.issues) ? { ...h, level: h.issues.length ? 'note' : 'ok' } : null);
  const healthOf = (d) => normHealth(d && d.health);
  function healthCell(d) {
    const h = healthOf(d);
    if (!h) return '<span class="sub">chưa gửi</span>';
    const [cls, txt] = HEALTH_TXT[h.level];
    const n = (h.issues || []).length;
    return `<span class="pill ${cls} no-dot" title="${esc((h.issues || []).map((i) => i.text).join('\n'))}">${esc(txt)}${n ? ` · ${n}` : ''}</span>`;
  }
  // Tiêu đề sự kiện sức khỏe "may.<mã>" (dòng thời gian; trang Cảnh báo có tiêu đề từ server).
  function healthTitle(id) {
    if (!id.startsWith('may.')) return '';
    const [kind, arg] = id.slice(4).split(/:(.*)/s);
    return ({ disk_full: `Phân vùng ${arg} sắp đầy`, inode_full: `Phân vùng ${arg} hết inode`, fs_ro: `Phân vùng ${arg} bị chuyển sang chỉ đọc`,
      io_err: `Ổ ${arg} có lỗi I/O`, raid: `RAID ${arg} hỏng`, svc: `Dịch vụ ${arg} không chạy`, time: 'Đồng hồ chưa đồng bộ',
      mem: 'RAM thấp kéo dài', temp: 'Nhiệt độ máy cao' })[kind] || 'Sức khỏe máy';
  }

  // SMART các ổ (tác vụ root riêng đọc mỗi ngày; agent gửi kèm trạng thái máy).
  // Tình trạng đọc SMART của máy (server tính, health.smart): nhãn, màu, cách xử lý.
  const SMART_STATE = {
    ok: ['pill-ok', 'Đọc được', 'đã có SMART'],
    missing: ['pill-warn', 'Chưa cài tác vụ', 'chạy bộ cài agent một lần với --smart-only (menu agent mục 9)'],
    old: ['', 'Agent cũ', 'phát hành bản agent mới (có SMART) cho máy'],
    stale: ['pill-warn', 'Kết quả cũ', 'tác vụ SMART không chạy hơn 3 ngày: systemctl status scs-agent-smart.timer'],
    error: ['pill-warn', 'Lỗi kết quả', 'xem log: journalctl -u scs-agent-smart'],
    unreadable: ['', 'Không đọc được ổ', 'ổ sau card RAID phần cứng / ổ USB / SAS — chưa hỗ trợ'],
    nodisk: ['', 'Không thấy ổ', 'tác vụ không tìm thấy ổ sd* / nvme'],
  };
  const smartOf = (d) => (d && d.health && d.health.smart) || '';
  function smartCell(d) {
    const s = SMART_STATE[smartOf(d)];
    return s ? `<span class="pill ${s[0]} no-dot" title="${esc(s[2])}">${esc(s[1])}</span>` : '<span class="sub">—</span>';
  }

  function smartSection(sm) {
    if (!sm) return `<h4>SMART</h4><p class="hint">Agent bản cũ chưa đọc SMART: ${esc(SMART_STATE.old[2])}.</p>`;
    if (!sm.at) return `<h4>SMART</h4><p class="hint">Chưa có kết quả SMART: máy chưa cài tác vụ đọc SMART hoặc tác vụ chưa chạy lần nào
      (chạy 20 phút sau khi bật máy, rồi mỗi ngày). Cài một lần trên máy:
      <code>sudo bash scs-agent/scripts/install.sh --smart-only</code> (menu agent mục 9).</p>`;
    const when = sm.at ? `đọc lúc ${esc(fmtFull(sm.at))}${(Date.now() - new Date(sm.at)) > 3 * 86400e3 ? ' — <strong>đã cũ hơn 3 ngày</strong> (tác vụ không chạy?)' : ''}` : '';
    const num = (v) => (v === undefined || v === null ? null : fmtNum(v));
    const rows = (sm.disks || []).map((d) => {
      if (!d.ok) return `<li><span class="mono">${esc(d.name)}</span> <span class="sub">${esc(d.kind.toUpperCase())} · không đọc được: ${esc(d.note || '')}</span></li>`;
      const bits = [];
      if (d.passed === false) bits.push(`<strong class="txt-bad">ổ tự báo sắp hỏng</strong>${(d.failing || []).length ? ` (${esc(d.failing.join('; '))})` : ''}`);
      else if (d.passed === true) bits.push('ổ tự đánh giá: đạt');
      if (d.percent_used != null) bits.push(`đã dùng ${esc(d.percent_used)}% tuổi thọ${d.kind === 'ata' ? ` (ước tính, thuộc tính ${esc(d.wear_attr)})` : ''}`);
      if (d.temp_c) bits.push(`${esc(d.temp_c)}°C`);
      if (d.power_on_hours != null) bits.push(`${num(d.power_on_hours)} giờ chạy`);
      if (d.media_errors != null) bits.push(`${num(d.media_errors)} lỗi media`);
      if (d.reallocated != null) bits.push(`${num(d.reallocated)} sector đã thay`);
      if (d.pending != null) bits.push(`${num(d.pending)} chờ thay`);
      if (d.uncorrectable != null) bits.push(`${num(d.uncorrectable)} không đọc được`);
      if (d.crc_errors != null) bits.push(`${num(d.crc_errors)} lỗi CRC (cáp)`);
      if (d.unsafe_shutdowns != null) bits.push(`${num(d.unsafe_shutdowns)} lần tắt đột ngột`);
      return `<li><span class="mono">${esc(d.name)}</span> <span class="sub">${esc(d.kind.toUpperCase())} · ${bits.join(' · ')}</span></li>`;
    }).join('');
    return `<h4>SMART <span class="sub">${when}</span></h4>
      ${sm.error ? `<p class="hint">${esc(sm.error)}</p>` : ''}
      ${rows ? `<ul class="health-list">${rows}</ul>` : ''}`;
  }

  // Thẻ "Tình trạng máy" trong chi tiết máy.
  function healthSection(st, h) {
    if (!st) return `<h3>Tình trạng máy</h3><p class="hint">Agent chưa gửi trạng thái máy (agent bản cũ: phát hành bản agent mới).</p>`;
    const pct = (used, total) => (total > 0 ? (used * 100) / total : -1);
    const memUsed = st.mem_total_kb ? st.mem_total_kb - st.mem_available_kb : 0;
    const swapUsed = st.swap_total_kb ? st.swap_total_kb - st.swap_free_kb : 0;
    const issues = (h && h.issues) || [];
    const disks = (st.disks || []).map((d) => {
      const used = d.total_bytes - Math.min(d.free_bytes, d.total_bytes);
      const ino = d.inodes_total ? ` · inode ${Math.round(pct(d.inodes_total - d.inodes_free, d.inodes_total))}%` : '';
      return meter(`${d.mount} (${d.fs})${d.read_only ? ' — CHỈ ĐỌC' : ''}`, pct(used, d.total_bytes),
        `${fmtBytes(used)} / ${fmtBytes(d.total_bytes)}`, `${d.device || ''}${ino}`);
    }).join('');
    const block = (st.block || []).map((b) => `<li><span class="mono">${esc(b.name)}</span> ${esc(b.model || '')}
      <span class="sub">${esc(fmtBytes(b.size_bytes))} · ${b.ssd ? 'SSD' : 'HDD'} · ${b.io_err_known
        ? (b.io_errors ? `<strong class="txt-bad">${fmtNum(b.io_errors)} lỗi I/O từ lần khởi động</strong>` : 'không có lỗi I/O')
        : 'không có bộ đếm lỗi I/O'}</span></li>`).join('');
    const raid = (st.raid || []).map((r) => `<li><span class="mono">${esc(r.name)}</span> ${esc(r.level)} · ${r.active}/${r.disks} ổ
      ${r.degraded ? '<span class="pill pill-bad no-dot">Hỏng</span>' : r.sync ? `<span class="pill pill-warn no-dot">${esc(r.sync)}</span>` : '<span class="pill pill-ok no-dot">OK</span>'}</li>`).join('');
    const svcs = (st.services || []).map((s) => `<li><span class="mono">${esc(s.name)}</span>
      <span class="pill ${s.active === 'active' ? 'pill-ok' : s.active === 'failed' || s.active === 'inactive' ? 'pill-bad' : 'pill-warn'} no-dot">${esc(s.active)}${s.sub ? ` · ${esc(s.sub)}` : ''}</span></li>`).join('');
    return `<h3>Tình trạng máy ${h ? `<span class="pill ${HEALTH_TXT[h.level][0]} no-dot">${esc(HEALTH_TXT[h.level][1])}</span>` : ''}</h3>
      ${issues.length ? `<ul class="health-notes">${issues.map((i) => `<li>${esc(i.text)}</li>`).join('')}</ul>` : '<p class="hint">Không có ghi nhận.</p>'}
      <dl class="kv">
        <dt>Hệ điều hành</dt><dd>${esc(st.os || '—')} <span class="sub mono">${esc(st.kernel || '')}</span></dd>
        <dt>Máy chạy</dt><dd>${esc(fmtUptime(st.boot_uptime_s))}</dd>
        <dt>CPU</dt><dd>${esc(st.cpus || '—')} lõi · tải ${esc((st.load || []).map((x) => x.toFixed(2)).join(' / ') || '—')}${st.temp_c ? ` · ${esc(st.temp_c)}°C` : ''}</dd>
        <dt>Đồng hồ</dt><dd>${!st.time_sync || !st.time_sync.checked ? 'không kiểm được' : st.time_sync.synced ? 'Đã đồng bộ NTP' : '<span class="pill pill-warn no-dot">Chưa đồng bộ</span>'}</dd>
      </dl>
      <div class="health-meters">
        ${meter('RAM', pct(memUsed, st.mem_total_kb), `${fmtBytes(memUsed * 1024)} / ${fmtBytes(st.mem_total_kb * 1024)}`)}
        ${st.swap_total_kb ? meter('Swap', pct(swapUsed, st.swap_total_kb), `${fmtBytes(swapUsed * 1024)} / ${fmtBytes(st.swap_total_kb * 1024)}`) : ''}
        ${disks}
      </div>
      ${block ? `<h4>Ổ vật lý</h4><ul class="health-list">${block}</ul>` : ''}
      ${smartSection(st.smart)}
      ${raid ? `<h4>RAID</h4><ul class="health-list">${raid}</ul>` : ''}
      ${svcs ? `<h4>Dịch vụ theo dõi</h4><ul class="health-list">${svcs}</ul>` : ''}
      ${(st.errors || []).length ? `<details><summary class="sub">${fmtNum(st.errors.length)} phần agent không đọc được</summary><ul class="health-list">${st.errors.map((e) => `<li class="sub">${esc(e)}</li>`).join('')}</ul></details>` : ''}`;
  }

  // ---------------------------------------------------------------- trang: Máy
  // Gom theo mã siêu thị; viền màu theo máy tệ nhất trong siêu thị (cảnh báo đang mở):
  //   đỏ  = cảnh báo nghiêm trọng (critical) hoặc mất liên lạc: cần người xử lý
  //   vàng = cảnh báo khác đang mở (mức cao tự đóng sau 2 giờ, mức thấp, IP lạ...) hoặc có máy chờ duyệt
  //   xanh = mọi máy OK
  const RANK = { ok: 0, warn: 1, bad: 2 };
  const worst = (a, b) => (RANK[b] > RANK[a] ? b : a);
  const alertLevel = (a) => (a.severity === 'critical' || a.kind === 'offline' ? 'bad' : 'warn');
  const LEVEL_TXT = { ok: 'OK', warn: 'Đang chờ xử lý', bad: 'Cần xử lý' };

  async function pageDevices(params) {
    setTitle('Máy');
    const page = view;
    const state = { q: params.get('q') || '', status: params.get('status') || 'approved', page: 0, list: [],
      resp: null, stores: {}, open: new Set(),
      fCode: params.get('store') || '', fMgr: params.get('manager') || '', fLead: params.get('leader') || '',
      mine: params.get('mine') === '1' };

    page.innerHTML = `
      <div class="card">
        <div class="toolbar">
          <input type="search" id="dev-q" placeholder="Tìm mã siêu thị, hostname, IP, mã khóa, bộ rule…" value="${esc(state.q)}" aria-label="Tìm máy">
          <select id="dev-status" aria-label="Lọc trạng thái">
            <option value="approved">Đang hoạt động</option><option value="revoked">Đã thu hồi</option>
            <option value="rejected">Đã từ chối</option>
          </select>
          <label class="chk"><input type="checkbox" id="dev-sick"> Chỉ máy có ghi nhận sức khỏe</label>
          <span class="count" id="dev-count"></span>
          <button type="button" class="btn btn-sm" id="dev-import" title="Nạp thông tin siêu thị từ file .xlsx / .csv (quyền: Duyệt và phát hành rule trở lên)">Nạp thông tin từ file</button>
          <div class="right store-legend" aria-hidden="true">
            <span class="lg lg-bad">Cần xử lý</span><span class="lg lg-warn">Đang chờ xử lý</span><span class="lg lg-ok">OK</span>
          </div>
        </div>
        <div class="toolbar dev-filters">
          <span class="sub">Lọc theo thông tin siêu thị đã nạp:</span>
          <label class="inline">Mã kho <input id="f-code" placeholder="vd: 13645, 14390" value="${esc(state.fCode)}" autocomplete="off"></label>
          <label class="inline">Quản lý <input id="f-mgr" list="dl-mgr" placeholder="mã hoặc tên" value="${esc(state.fMgr)}" autocomplete="off"></label>
          <label class="inline">Trưởng nhóm <input id="f-lead" list="dl-lead" placeholder="mã hoặc tên" value="${esc(state.fLead)}" autocomplete="off"></label>
          ${me && me.account ? `<label class="chk"><input type="checkbox" id="f-mine"${state.mine ? ' checked' : ''}> Siêu thị của tôi (${esc(me.account)})</label>` : ''}
          <button type="button" class="btn btn-sm" id="f-clear">Xóa lọc</button>
          <datalist id="dl-mgr"></datalist><datalist id="dl-lead"></datalist>
        </div>
        <div id="dev-groups" class="store-groups"><p class="empty">Đang tải…</p></div>
        <div class="pager"><span id="dev-range"></span><div class="btns">
          <button class="btn btn-sm" id="dev-prev">Trước</button><button class="btn btn-sm" id="dev-next">Sau</button></div></div>
      </div>`;
    $('#dev-status').value = state.status;

    // Gợi ý cho ô lọc: lấy từ thông tin siêu thị đã nạp, người phụ trách nhiều siêu thị xếp trước. Gợi ý người chỉ có
    // giá trị "mã - Tên", không kèm nhãn: Firefox chỉ hiện nhãn của <option> (nhãn "N siêu thị" che mất tên người).
    const fillFilterLists = () => {
      const count = (field) => {
        const m = new Map();
        Object.values(state.stores).forEach((x) => { const v = (x[field] || '').trim(); if (v) m.set(v, (m.get(v) || 0) + 1); });
        return [...m.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
      };
      $('#dl-mgr').innerHTML = count('manager').map(([v]) => `<option value="${esc(v)}"></option>`).join('');
      $('#dl-lead').innerHTML = count('leader').map(([v]) => `<option value="${esc(v)}"></option>`).join('');
    };

    const devRow = (d, lvl) => `
      <tr class="clickable" data-id="${d.id}">
        <td><span class="dot-lvl lvl-${lvl}" title="${esc(LEVEL_TXT[lvl])}"></span><span class="strong mono">${esc(d.hostname)}</span><span class="sub mono">${esc(d.key_id)}</span></td>
        <td class="mono">${esc(d.tn ? `TN${d.tn}${d.role ? ' · ' + d.role : ''}` : '—')}</td>
        <td>${d.last_seen ? esc(ago(new Date(d.last_seen))) : '—'}</td>
        <td class="hide-sm mono">${esc(d.last_ip || d.enroll_ip)}</td>
        <td class="hide-sm mono">${esc(d.agent_version || '—')}</td>
        <td class="hide-sm">${ruleCell(d.rules)}</td>
        <td>${healthCell(d)}</td>
      </tr>`;

    // Server lọc, gom theo siêu thị, tô màu và chia trang (GET /admin/v1/devices/stores); trình duyệt chỉ nhận một trang.
    const render = () => {
      const r = state.resp;
      if (!r) return;
      const colored = state.status === 'approved';
      const q = state.q.trim().toLowerCase();
      state.page = r.page;
      $('#dev-count').textContent = `${fmtNum(r.stores)} siêu thị · ${fmtNum(r.devices)} máy` +
        (colored && (r.bad || r.warn) ? ` · ${fmtNum(r.bad)} cần xử lý, ${fmtNum(r.warn)} đang chờ` : '');
      $('#dev-range').textContent = r.pages > 1 ? `Trang ${r.page + 1} / ${r.pages}` : '';
      $('#dev-prev').disabled = r.page === 0;
      $('#dev-next').disabled = r.page >= r.pages - 1;
      const exact = q && r.stores === 1;
      $('#dev-groups').innerHTML = r.groups.map((g) => {
        const shown = new Set(g.shown);
        const show = g.devices.filter((d) => shown.has(d.id));
        const open = state.open.has(g.code) || exact || (q && !g.code.toLowerCase().includes(q));
        const pos = g.devices.map((d) => (d.tn ? `TN${d.tn}` : '')).filter(Boolean).join(' · ');
        const badges = [
          g.bad ? `<span class="pill pill-bad no-dot">${fmtNum(g.bad)} cần xử lý</span>` : '',
          g.warn ? `<span class="pill pill-warn no-dot">${fmtNum(g.warn)} đang chờ</span>` : '',
          g.pending ? `<span class="pill pill-warn no-dot">${fmtNum(g.pending)} chờ duyệt</span>` : '',
        ].join('');
        return `<div class="store-group lvl-${g.level}${open ? ' open' : ''}">
          <button type="button" class="store-head" data-store="${esc(g.code)}" aria-expanded="${open}">
            <span class="chev" aria-hidden="true"></span>
            <span class="store-code"><span class="mono">${esc(g.code || 'Chưa có mã siêu thị')}</span>${g.info && g.info.name ? ` - ${esc(g.info.name)}` : ''}</span>
            <span class="store-meta">${fmtNum(g.devices.length)} máy${pos ? ` · ${esc(pos)}` : ''}${g.info && g.info.manager ? ` · QL: ${esc(g.info.manager)}` : ''}${g.info && g.info.leader ? ` · Trưởng nhóm: ${esc(g.info.leader)}` : ''}</span>
            <span class="store-badges">${badges}${g.level !== 'none' && !badges ? `<span class="pill pill-ok no-dot">OK</span>` : ''}</span>
            <span class="store-last hide-sm">${g.last ? esc(ago(new Date(g.last))) : '—'}</span>
          </button>
          ${open ? `${g.code ? storeSummary(g.code, g.info) : ''}<div class="table-wrap"><table class="store-devs">
            <thead><tr><th>Máy</th><th>Vị trí</th><th>Liên lạc lần cuối</th><th class="hide-sm">IP</th><th class="hide-sm">Agent</th><th class="hide-sm">Bộ rule</th><th>Sức khỏe</th></tr></thead>
            <tbody>${show.map((d) => devRow(d, g.levels[g.devices.indexOf(d)])).join('')}</tbody></table></div>` : ''}
        </div>`;
      }).join('') || `<p class="empty">${r.total ? 'Không có máy nào khớp tìm kiếm.' : 'Không có máy nào.'}</p>`;
    };

    const query = () => {
      const u = new URLSearchParams({ status: state.status, page: String(state.page) });
      if (state.q.trim()) u.set('q', state.q.trim());
      if (state.sick) u.set('sick', '1');
      if (state.fCode.trim()) u.set('store', state.fCode.trim());
      if (state.fMgr.trim()) u.set('manager', state.fMgr.trim());
      if (state.fLead.trim()) u.set('leader', state.fLead.trim());
      if (state.mine) u.set('mine', '1');
      return u.toString();
    };
    let seq = 0; // chỉ vẽ kết quả của lần tải mới nhất (gõ nhanh không bị kết quả cũ đè)
    let storesAt = 0;
    const load = async () => {
      const my = ++seq;
      try {
        // Thông tin siêu thị (gợi ý ô lọc, tên siêu thị) đổi hiếm: tải lại tối đa mỗi phút.
        const needStores = Date.now() - storesAt > 60000;
        const [resp, stores] = await Promise.all([
          getJSON(`/admin/v1/devices/stores?${query()}`),
          needStores ? getJSON('/admin/v1/stores').then((j) => j.stores).catch(() => null) : null,
        ]);
        if (my !== seq) return;
        if (stores) {
          storesAt = Date.now();
          const byCode = {};
          stores.forEach((x) => { byCode[x.code] = x; });
          storeCache = byCode;
          state.stores = byCode;
          fillFilterLists();
        }
        const sig = query() + JSON.stringify(resp);
        if (sig === state.sig) return; // không đổi: không vẽ lại
        Object.assign(state, { sig, resp, list: resp.groups.flatMap((g) => g.devices) });
      } catch (err) {
        if (page === view && my === seq) showLoadError(page, err);
        return;
      }
      if (page === view) render();
    };
    // Gõ tìm / lọc: chờ ngừng gõ 250 ms rồi mới hỏi server.
    let typing = null;
    const reload = (resetPage) => {
      if (resetPage) state.page = 0;
      clearTimeout(typing);
      typing = setTimeout(load, 250);
    };

    $('#dev-import').addEventListener('click', () => importStores(() => { state.sig = ''; storesAt = 0; load(); }));
    $('#dev-q').addEventListener('input', (e) => { state.q = e.target.value; reload(true); });
    $('#dev-sick').addEventListener('change', (e) => { state.sick = e.target.checked; reload(true); });
    // Bộ lọc mã kho / quản lý / trưởng nhóm: server lọc theo thông tin siêu thị đã nạp.
    const onFilter = () => {
      state.fCode = $('#f-code').value; state.fMgr = $('#f-mgr').value; state.fLead = $('#f-lead').value;
      reload(true);
    };
    ['#f-code', '#f-mgr', '#f-lead'].forEach((id) => $(id).addEventListener('input', onFilter));
    if ($('#f-mine')) $('#f-mine').addEventListener('change', (e) => { state.mine = e.target.checked; reload(true); });
    $('#f-clear').addEventListener('click', () => {
      ['#f-code', '#f-mgr', '#f-lead'].forEach((id) => { $(id).value = ''; });
      if ($('#f-mine')) { $('#f-mine').checked = false; state.mine = false; }
      onFilter();
    });
    $('#dev-status').addEventListener('change', (e) => { state.status = e.target.value; state.page = 0; state.open.clear(); load(); });
    $('#dev-prev').addEventListener('click', () => { state.page--; load(); });
    $('#dev-next').addEventListener('click', () => { state.page++; load(); });
    $('#dev-groups').addEventListener('click', (e) => {
      const edit = e.target.closest('[data-store-edit]');
      if (edit) { editStore(edit.dataset.storeEdit, state.stores, () => { state.sig = ''; load(); }); return; }
      const h = e.target.closest('.store-head');
      if (h) {
        const k = h.dataset.store;
        if (state.open.has(k)) state.open.delete(k); else state.open.add(k);
        render();
        return;
      }
      const tr = e.target.closest('tr[data-id]');
      if (tr) showDevice(state.list.find((d) => String(d.id) === tr.dataset.id), load);
    });
    load();
    liveReload = load;
    liveTopic = 'health';
  }


  // ---------------------------------------------------------------- trang: Sức khỏe máy (tham khảo)
  // Tách hoàn toàn với Cảnh báo: chỉ đọc trạng thái agent gửi gần nhất, không mở / đóng gì. Bấm máy để xem chi tiết.
  const HEALTH_KINDS = { disk_full: 'Ổ đầy', fs_ro: 'Phân vùng chỉ đọc', io_err: 'Lỗi I/O ổ', raid: 'RAID hỏng', svc: 'Dịch vụ dừng',
    inode_full: 'Hết inode', temp: 'Nhiệt độ cao', time: 'Đồng hồ lệch', mem: 'RAM thấp',
    smart_fail: 'SMART báo hỏng', smart_wear: 'SSD mòn', smart_sector: 'Sector hỏng', smart_media: 'Lỗi media NVMe', smart_crc: 'Lỗi cáp (CRC)' };
  const healthKind = (code) => String(code).split(':')[0];

  async function pageHealth(params) {
    setTitle('Sức khỏe máy');
    const page = view;
    const state = { q: params.get('q') || '', level: params.get('level') || 'note', kind: params.get('kind') || '',
      smart: params.get('smart') || '', page: 0, list: [] };
    if (state.smart && !params.get('level')) state.level = 'all';
    const PAGE = 50;
    page.innerHTML = `
      <div class="callout callout-info"><strong>Thông tin tham khảo.</strong> Trạng thái máy agent gửi trong heartbeat gần nhất (ổ đĩa, ổ vật lý và lỗi I/O, RAID,
        dịch vụ, RAM, nhiệt độ, đồng hồ). Không chấm mức, không phải cảnh báo: không mở sự cố, không tính vào trang Cảnh báo; hết thì ghi nhận tự mất.</div>
      <div class="grid-kpi" id="hl-kpi"></div>
      <div class="card">
        <div class="card-head"><h2>Ghi nhận đang có</h2><span class="sub">Bấm để lọc</span></div>
        <div class="chips hl-kinds" id="hl-kinds"></div>
      </div>
      <div class="card">
        <div class="card-head"><h2>SMART ổ cứng</h2><span class="sub">Máy nào đã đọc được SMART, máy nào chưa và vì sao — bấm để lọc</span></div>
        <div class="chips hl-kinds" id="hl-smart"></div>
        <p class="hint">Máy đang chạy cần cài tác vụ SMART một lần (bản cập nhật agent không tự cài được tác vụ chạy bằng root):
          <code>sudo bash scs-agent/scripts/install.sh --smart-only</code> — menu agent mục 9. Tác vụ chạy 20 phút sau khi bật máy, rồi mỗi ngày.</p>
      </div>
      <div class="card">
        <div class="toolbar">
          <input type="search" id="hl-q" placeholder="Tìm mã siêu thị, hostname, ghi nhận…" value="${esc(state.q)}" aria-label="Tìm máy">
          <select id="hl-level" aria-label="Lọc mức">
            <option value="note">Có ghi nhận</option><option value="ok">Không có ghi nhận</option>
            <option value="none">Chưa gửi</option><option value="all">Tất cả</option>
          </select>
          <span class="count" id="hl-count"></span>
        </div>
        <div class="table-wrap"><table>
          <thead><tr><th>Máy</th><th>Sức khỏe</th><th>Ghi nhận</th><th>SMART</th><th class="hide-sm">Liên lạc lần cuối</th><th class="hide-sm">Agent</th></tr></thead>
          <tbody id="hl-rows"><tr><td colspan="6" class="empty">Đang tải…</td></tr></tbody>
        </table></div>
        <div class="pager"><span id="hl-range"></span><div class="btns">
          <button class="btn btn-sm" id="hl-prev">Trước</button><button class="btn btn-sm" id="hl-next">Sau</button></div></div>
      </div>`;
    $('#hl-level').value = state.level;

    // Server lọc, đếm và chia trang (GET /admin/v1/devices/health); trình duyệt chỉ nhận một trang.
    const render = () => {
      const r = state.resp;
      if (!r) return;
      const c = r.counts;
      state.page = r.page;
      $('#hl-kpi').innerHTML = `
        ${kpi('Có ghi nhận', fmtNum(c.level.note || 0), 'máy có điểm cần xem (tham khảo)')}
        ${kpi('Không có ghi nhận', fmtNum(c.level.ok || 0), 'máy đã gửi trạng thái')}
        ${kpi('Chưa gửi', fmtNum(c.level.none || 0), 'agent bản cũ / chưa có heartbeat')}`;
      const smartCnt = c.smart || {};
      const smartKeys = [...Object.keys(SMART_STATE), 'none'].filter((k) => smartCnt[k]);
      $('#hl-smart').innerHTML = `<button type="button" class="chip${state.smart ? '' : ' active'}" data-smart="">Tất cả</button>` +
        smartKeys.map((k) => `<button type="button" class="chip${state.smart === k ? ' active' : ''}" data-smart="${esc(k)}"
          title="${esc(k === 'none' ? 'agent chưa gửi trạng thái máy / server bản cũ chưa tính' : SMART_STATE[k][2])}">${esc(k === 'none' ? 'Chưa rõ' : SMART_STATE[k][1])} · ${fmtNum(smartCnt[k])}</button>`).join('');
      const kindList = Object.entries(c.kinds || {}).sort((a, b) => b[1] - a[1]);
      $('#hl-kinds').innerHTML = kindList.length
        ? `<button type="button" class="chip${state.kind ? '' : ' active'}" data-kind="">Tất cả</button>` +
          kindList.map(([k, n]) => `<button type="button" class="chip${state.kind === k ? ' active' : ''}" data-kind="${esc(k)}">${esc(HEALTH_KINDS[k] || k)} · ${fmtNum(n)}</button>`).join('')
        : '<p class="hint">Không máy nào có ghi nhận.</p>';
      $('#hl-count').textContent = `${fmtNum(r.matched)} / ${fmtNum(r.total)} máy`;
      $('#hl-range').textContent = r.pages > 1 ? `Trang ${r.page + 1} / ${r.pages}` : '';
      $('#hl-prev').disabled = r.page === 0;
      $('#hl-next').disabled = r.page >= r.pages - 1;
      $('#hl-rows').innerHTML = r.devices.map((d) => {
        const h = healthOf(d);
        const issues = (h && h.issues) || [];
        return `<tr class="clickable" data-id="${d.id}">
          <td><span class="strong mono">${esc(d.hostname)}</span><span class="sub">${esc(d.store_code ? storeLabel(d.store_code) : 'chưa có mã siêu thị')}</span></td>
          <td>${healthCell(d)}</td>
          <td>${issues.length ? `<ul class="health-notes">${issues.map((i) => `<li>${esc(i.text)}</li>`).join('')}</ul>`
            : `<span class="sub">${h ? 'Không có ghi nhận' : 'Agent chưa gửi trạng thái máy'}</span>`}</td>
          <td>${smartCell(d)}</td>
          <td class="hide-sm">${d.last_seen ? esc(ago(new Date(d.last_seen))) : '—'}</td>
          <td class="hide-sm mono">${esc(d.agent_version || '—')}</td></tr>`;
      }).join('') || `<tr><td colspan="6" class="empty">${r.total ? 'Không có máy nào khớp bộ lọc.' : 'Không có máy nào.'}</td></tr>`;
    };

    const query = () => {
      const u = new URLSearchParams({ level: state.level, page: String(state.page), size: String(PAGE) });
      if (state.kind) u.set('kind', state.kind);
      if (state.smart) u.set('smart', state.smart);
      if (state.q.trim()) u.set('q', state.q.trim());
      return u.toString();
    };
    let seq = 0;
    const load = async () => {
      const my = ++seq;
      try {
        const [resp] = await Promise.all([getJSON(`/admin/v1/devices/health?${query()}`), loadStoreCache()]);
        if (my !== seq) return;
        const sig = query() + JSON.stringify(resp);
        if (sig === state.sig) return;
        Object.assign(state, { sig, resp, list: resp.devices });
      } catch (err) {
        if (page === view && my === seq) showLoadError(page, err);
        return;
      }
      if (page === view) render();
    };
    let typing = null;
    $('#hl-q').addEventListener('input', (e) => { state.q = e.target.value; state.page = 0; clearTimeout(typing); typing = setTimeout(load, 250); });
    $('#hl-level').addEventListener('change', (e) => { state.level = e.target.value; state.page = 0; load(); });
    $('#hl-kinds').addEventListener('click', (e) => {
      const b = e.target.closest('[data-kind]'); if (!b) return;
      state.kind = b.dataset.kind;
      if (state.kind && (state.level === 'ok' || state.level === 'none')) { state.level = 'note'; $('#hl-level').value = 'note'; }
      state.page = 0; load();
    });
    $('#hl-smart').addEventListener('click', (e) => {
      const b = e.target.closest('[data-smart]'); if (!b) return;
      state.smart = b.dataset.smart;
      if (state.smart) { state.level = 'all'; $('#hl-level').value = 'all'; state.kind = ''; }
      state.page = 0; load();
    });
    $('#hl-prev').addEventListener('click', () => { state.page--; load(); });
    $('#hl-next').addEventListener('click', () => { state.page++; load(); });
    $('#hl-rows').addEventListener('click', (e) => {
      const tr = e.target.closest('tr[data-id]');
      if (tr) showDevice(state.list.find((d) => String(d.id) === tr.dataset.id), load);
    });
    load();
    liveReload = load;
    liveTopic = 'health';
  }

  // ---------------------------------------------------------------- Thiết bị LAN (kiểm kê, chỉ tham khảo)
  // Mọi máy có agent kiểm sơ đồ LAN của bộ rule (schema 4) khoảng 2 giờ một lần; server gộp theo siêu thị.
  // Chấm: xanh lá = online · xám = chưa từng thấy (siêu thị không có) · cam = vắng · nâu viền đứt = lâu không thấy
  // (> 30 ngày) · tím = lệch giữa các máy · chấm rỗng = không rõ (không máy nào báo trong 5 giờ).
  const LAN_ST = {
    online: ['Online', 'có máy thấy trong 5 giờ'],
    never: ['Chưa từng thấy', 'chưa máy nào thấy: coi như siêu thị không có, không tính thiếu'],
    absent: ['Vắng', 'từng thấy, quá 5 giờ không máy nào thấy'],
    gone: ['Lâu không thấy', 'quá 30 ngày không thấy: có thể đã gỡ / hỏng hẳn'],
    unknown: ['Không rõ', 'không máy nào của siêu thị báo trong 5 giờ'],
    lech: ['Lệch', 'có máy liên tục không thấy trong khi máy khác thấy: nghi đường mạng của máy đó'],
  };
  const LAN_TYPE_ORDER = ['can', 'tn', 'may_in', 'dvr', 'mang', 'khac'];
  let lanTypes = { can: 'Cân', tn: 'Máy thu ngân', may_in: 'Máy in', dvr: 'Đầu ghi', mang: 'Thiết bị mạng', khac: 'Khác' };
  const lanDotCls = (s, lech, tn) => `lan-dot st-${esc(s)}${lech ? ' lech' : ''}${tn === 'chua_agent' ? ' tn-noagent' : ''}`;
  const lanTip = (x) => `${x.label || x.l || lanTypes[x.type || x.t] || ''} · ${x.ip}${x.port ? ':' + x.port : ''} — ${(LAN_ST[x.status || x.s] || [x.status || x.s])[0]}`
    + `${(x.lech && x.lech.length) || x.x ? ' · lệch' : ''}${x.tn === 'chua_agent' ? ' · chưa có agent' : x.tn === 'chua_ro' ? ' · chưa rõ agent' : ''}`;
  const lanLegend = () => `<div class="lan-legend">
      ${['online', 'never', 'absent', 'gone', 'unknown'].map((k) => `<span title="${esc(LAN_ST[k][1])}"><i class="lan-dot st-${k}"></i>${esc(LAN_ST[k][0])}</span>`).join('')}
      <span title="${esc(LAN_ST.lech[1])}"><i class="lan-dot st-online lech"></i>Lệch</span>
      <span title="máy thu ngân quét thấy nhưng không máy agent nào ở IP đó"><i class="lan-dot st-online tn-noagent"></i>Máy TN chưa có agent</span></div>`;
  const lanDotsHTML = (dots) => {
    const groups = {};
    (dots || []).forEach((d) => { (groups[d.t] = groups[d.t] || []).push(d); });
    const order = [...LAN_TYPE_ORDER, ...Object.keys(groups).filter((k) => !LAN_TYPE_ORDER.includes(k))];
    return `<div class="lan-dots">${order.filter((k) => groups[k]).map((k) => `<span class="lan-group" title="${esc(lanTypes[k] || k)}">${
      groups[k].map((d) => `<i class="${lanDotCls(d.s, d.x, d.tn)}" title="${esc(lanTip(d))}"></i>`).join('')}</span>`).join('')}</div>`;
  };

  async function pageLAN(params) {
    setTitle('Thiết bị LAN');
    const page = view;
    const state = { q: params.get('q') || '', filter: params.get('f') || 'all', type: params.get('type') || '', page: 0, list: [], meta: {} };
    const PAGE = 50;
    page.innerHTML = `
      <div class="callout callout-info"><strong>Thông tin tham khảo.</strong> Mọi máy có agent kiểm các thiết bị trong sơ đồ LAN của bộ rule
        (cân, máy thu ngân, máy in, đầu ghi…) khoảng 2 giờ một lần và gửi kèm heartbeat; server gộp kết quả các máy theo siêu thị.
        Không phải cảnh báo: không mở sự cố, không tính vào trang Cảnh báo. Lịch sử giữ 10 ngày.</div>
      <div id="lan-setup"></div>
      <div class="grid-kpi" id="lan-kpi"></div>
      <div class="card">
        <div class="card-head"><h2>Thiếu theo loại</h2><span class="sub">Số siêu thị có thiết bị vắng / lâu không thấy — bấm để lọc</span></div>
        <div class="chips" id="lan-types"></div>
      </div>
      <div class="card">
        <div class="toolbar">
          <input type="search" id="lan-q" placeholder="Tìm mã / tên siêu thị…" value="${esc(state.q)}" aria-label="Tìm siêu thị">
          <select id="lan-f" aria-label="Lọc trạng thái">
            <option value="missing">Thiếu thiết bị</option><option value="tn">Lệch máy thu ngân / agent</option>
            <option value="lech">Có thiết bị lệch</option><option value="unknown">Không rõ</option>
            <option value="full">Đủ thiết bị</option><option value="all">Tất cả</option>
          </select>
          <span class="count" id="lan-count"></span>
          <button type="button" class="btn btn-sm" id="lan-csv">Xuất CSV</button>
        </div>
        ${lanLegend()}
        <div class="table-wrap"><table>
          <thead><tr><th>Siêu thị</th><th>Có mặt</th><th>Thiết bị</th><th>Máy thu ngân</th><th class="hide-sm">Báo gần nhất</th></tr></thead>
          <tbody id="lan-rows"><tr><td colspan="5" class="empty">Đang tải…</td></tr></tbody>
        </table></div>
        <div class="pager"><span id="lan-range"></span><div class="btns">
          <button class="btn btn-sm" id="lan-prev">Trước</button><button class="btn btn-sm" id="lan-next">Sau</button></div></div>
      </div>`;
    $('#lan-f').value = state.filter;

    const tnBad = (s) => s.tn_no_agent > 0 || s.tn_wrong_ip > 0;
    const match = (s) => {
      switch (state.filter) {
        case 'missing': if (!(s.missing > 0)) return false; break;
        case 'full': if (s.unknown || s.missing > 0) return false; break;
        case 'unknown': if (!s.unknown) return false; break;
        case 'lech': if (!(s.lech > 0)) return false; break;
        case 'tn': if (!tnBad(s)) return false; break;
        default:
      }
      if (state.type && !((s.missing_by || {})[state.type] > 0)) return false;
      const q = state.q.trim().toLowerCase();
      return !q || [s.store, storeLabel(s.store)].some((v) => (v || '').toLowerCase().includes(q));
    };
    const filtered = () => state.list.filter(match);

    const render = () => {
      const all = state.list;
      const m = state.meta;
      $('#lan-setup').innerHTML = (m.allowErr ? `<div class="callout"><strong>SCS_LAN_ALLOW đang sai</strong> — server coi như trống, không ký bộ rule có sơ đồ LAN:
          ${esc(m.allowErr)}. Sửa bằng menu server mục 21.</div>` : '') + (!m.enabled ? '<div class="callout">Server chưa có phần lưu thiết bị LAN (chưa kết nối cơ sở dữ liệu / kho bộ rule).</div>'
        : !m.maps ? `<div class="callout">Chưa có bộ rule đã ký nào có <strong>sơ đồ LAN</strong>. Khai dải mạng được phép bằng
            <code>SCS_LAN_ALLOW</code> trong server.env${m.allow ? ' (đã khai)' : ' (<strong>chưa khai</strong>)'}, viết sơ đồ (mục <code>lan:</code>,
            <code>schema: 4</code>) trong bộ rule rồi ký và gán cho máy — xem docs/huong-dan-viet-rule.md.</div>` : '');
      let present = 0, ever = 0, miss = 0, unk = 0, noAgent = 0, tnStores = 0;
      const byType = {};
      all.forEach((s) => {
        present += s.present; ever += s.ever_seen;
        if (s.unknown) unk++; else if (s.missing > 0) miss++;
        noAgent += s.tn_no_agent;
        if (tnBad(s)) tnStores++;
        Object.keys(s.missing_by || {}).forEach((k) => { byType[k] = (byType[k] || 0) + 1; });
      });
      $('#lan-kpi').innerHTML = `
        ${kpi('Thiết bị có mặt', `${fmtNum(present)} / ${fmtNum(ever)}`, 'online / từng thấy (mọi siêu thị)')}
        ${kpi('Siêu thị thiếu thiết bị', fmtNum(miss), `trên ${fmtNum(all.length)} siêu thị có dữ liệu`)}
        ${kpi('Không rõ', fmtNum(unk), 'siêu thị không máy nào báo trong 5 giờ')}
        ${kpi('Máy TN chưa có agent', fmtNum(noAgent), 'quét thấy nhưng không máy agent nào ở IP đó')}
        ${kpi('Siêu thị lệch TN', fmtNum(tnStores), 'máy TN chưa có agent / máy agent sai IP')}`;
      const types = Object.entries(byType).sort((a, b) => b[1] - a[1]);
      $('#lan-types').innerHTML = types.length
        ? `<button type="button" class="chip${state.type ? '' : ' active'}" data-type="">Tất cả</button>` +
          types.map(([k, n]) => `<button type="button" class="chip${state.type === k ? ' active' : ''}" data-type="${esc(k)}">${esc(lanTypes[k] || k)} · ${fmtNum(n)}</button>`).join('')
        : '<p class="hint">Không siêu thị nào thiếu thiết bị.</p>';
      const rows = filtered();
      const pages = Math.max(1, Math.ceil(rows.length / PAGE));
      state.page = Math.min(state.page, pages - 1);
      $('#lan-count').textContent = `${fmtNum(rows.length)} / ${fmtNum(all.length)} siêu thị`;
      $('#lan-range').textContent = rows.length > PAGE ? `Trang ${state.page + 1} / ${pages}` : '';
      $('#lan-prev').disabled = state.page === 0;
      $('#lan-next').disabled = state.page >= pages - 1;
      $('#lan-rows').innerHTML = rows.slice(state.page * PAGE, state.page * PAGE + PAGE).map((s) => `
        <tr class="clickable" data-store="${esc(s.store)}">
          <td class="lan-store"><span class="strong mono">${esc(storeLabel(s.store))}</span>${s.unknown ? '<span class="sub">Không rõ — không máy nào báo trong 5 giờ</span>' : ''}</td>
          <td class="mono lan-count">${s.unknown ? '—' : `${fmtNum(s.present)} / ${fmtNum(s.ever_seen)}`}${s.missing ? `<span class="sub">thiếu ${fmtNum(s.missing)}</span>` : ''}</td>
          <td>${lanDotsHTML(s.dots)}</td>
          <td><span class="mono lan-count">${s.unknown ? '—' : 'quét ' + fmtNum(s.tn_scanned)} · agent ${fmtNum(s.tn_agents)}</span>${tnBad(s)
            ? `<span class="sub">${s.tn_no_agent ? `${fmtNum(s.tn_no_agent)} chưa có agent` : ''}${s.tn_no_agent && s.tn_wrong_ip ? ' · ' : ''}${s.tn_wrong_ip ? `${fmtNum(s.tn_wrong_ip)} sai IP` : ''}</span>` : ''}</td>
          <td class="hide-sm">${s.last_at ? esc(ago(new Date(s.last_at))) : '—'}</td></tr>`).join('')
        || `<tr><td colspan="5" class="empty">${all.length ? 'Không có siêu thị nào khớp bộ lọc.' : 'Chưa có siêu thị nào gửi kết quả kiểm thiết bị LAN.'}</td></tr>`;
    };

    const load = async () => {
      try {
        const [j] = await Promise.all([getJSON('/admin/v1/lan'), loadStoreCache()]);
        if (j.types) lanTypes = { ...lanTypes, ...j.types };
        state.meta = { enabled: j.enabled, maps: j.maps, allow: j.allow, allowErr: j.allow_err || '' };
        state.list = j.stores || [];
      } catch (err) {
        if (page === view) showLoadError(page, err);
        return;
      }
      if (page === view) render();
    };
    $('#lan-q').addEventListener('input', (e) => { state.q = e.target.value; state.page = 0; render(); });
    $('#lan-f').addEventListener('change', (e) => { state.filter = e.target.value; state.page = 0; render(); });
    $('#lan-types').addEventListener('click', (e) => {
      const b = e.target.closest('[data-type]'); if (!b) return;
      state.type = b.dataset.type;
      if (state.type) { state.filter = 'missing'; $('#lan-f').value = 'missing'; }
      state.page = 0; render();
    });
    $('#lan-prev').addEventListener('click', () => { state.page--; render(); });
    $('#lan-next').addEventListener('click', () => { state.page++; render(); });
    $('#lan-rows').addEventListener('click', (e) => {
      const tr = e.target.closest('tr[data-store]');
      if (tr) showLANStore(tr.dataset.store);
    });
    $('#lan-csv').addEventListener('click', () => {
      // Ô bắt đầu bằng = + - @ (tên siêu thị do người nhập) thì thêm ' để Excel không chạy như công thức.
      const cell = (v) => { let x = String(v ?? ''); if (/^[=+\-@\t\r]/.test(x)) x = "'" + x; return `"${x.replace(/"/g, '""')}"`; };
      const lines = [['Siêu thị', 'Tên', 'Thiết bị tổng online', 'Thiết bị offline - từng thấy', 'Thiết bị thiếu', 'Thiếu theo loại',
        'Tổng số máy TN có trong siêu thị', 'Máy có agent', 'Máy chưa có agent', 'Vị trí máy chưa có agent', 'Máy agent sai IP',
        'Báo gần nhất'].map(cell).join(',')];
      filtered().forEach((s) => {
        const info = storeCache[s.store] || {};
        const dots = s.dots || [];
        // Siêu thị "không rõ" (không máy nào báo trong 5 giờ): không biết thiết bị nào đang online/offline.
        const unk = (n) => (s.unknown ? 'Không rõ' : n);
        lines.push([s.store, info.name || '',
          unk(s.present), unk(Math.max(0, s.ever_seen - s.present)), unk(s.missing),
          Object.entries(s.missing_by || {}).map(([k, n]) => `${lanTypes[k] || k}: ${n}`).join('; '),
          dots.filter((d) => d.t === 'tn').length, s.tn_agents, s.tn_no_agent,
          dots.filter((d) => d.tn === 'chua_agent').map((d) => (d.l ? `${d.l} (${d.ip})` : d.ip)).join('; '),
          s.tn_wrong_ip, s.last_at || ''].map(cell).join(','));
      });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob(['﻿' + lines.join('\r\n')], { type: 'text/csv;charset=utf-8' }));
      a.download = `thiet-bi-lan-${new Date().toISOString().slice(0, 10)}.csv`;
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    });
    load();
    liveReload = load;
    liveTopic = 'lan';
  }

  async function showLANStore(code) {
    openDrawer(`Thiết bị LAN · ${storeLabel(code)}`, '<p class="hint">Đang tải…</p>');
    let j;
    try { j = await getJSON(`/admin/v1/lan/${encodeURIComponent(code)}`); } catch (err) {
      openDrawer(`Thiết bị LAN · ${storeLabel(code)}`, `<p class="hint">Không tải được: ${esc(err.message || String(err))}</p>`);
      return;
    }
    if (j.types) lanTypes = { ...lanTypes, ...j.types };
    const v = j.store;
    const when = (t) => (t ? `${fmtTime(new Date(t))} (${ago(new Date(t))})` : '—');
    const groups = {};
    (v.targets || []).forEach((t) => { (groups[t.type] = groups[t.type] || []).push(t); });
    const order = [...LAN_TYPE_ORDER, ...Object.keys(groups).filter((k) => !LAN_TYPE_ORDER.includes(k))];
    const cell = (t) => `<div class="lan-cell" title="${esc(lanTip(t))}">
        <i class="${lanDotCls(t.status, t.lech && t.lech.length, t.tn)}"></i>
        <div class="lan-cell-body"><span class="strong">${esc(t.label || lanTypes[t.type] || t.type)}</span>
          <span class="sub mono">${esc(t.ip)}${t.port ? ':' + t.port : ''}</span>
          <span class="sub">${esc((LAN_ST[t.status] || [t.status])[0])}${t.status !== 'never' && t.last_seen ? ' · thấy ' + esc(ago(new Date(t.last_seen))) : ''}</span>
          ${t.checkers ? `<span class="sub">${fmtNum(t.seen_by)}/${fmtNum(t.checkers)} máy thấy</span>` : ''}
          ${t.lech && t.lech.length ? `<span class="sub">Lệch: ${esc(t.lech.join(', '))} không thấy</span>` : ''}
          ${t.tn === 'khop' ? `<span class="sub">Agent: ${esc(t.tn_host || '')}</span>` : t.tn === 'chua_agent' ? '<span class="sub"><strong>Chưa có agent</strong></span>'
            : t.tn === 'chua_ro' ? '<span class="sub" title="còn máy agent của siêu thị chưa gửi kết quả kiểm (agent bản cũ) — có thể chính là máy này">Chưa rõ agent</span>' : ''}
          ${t.flap ? '<span class="sub">Chập chờn hôm nay</span>' : ''}</div></div>`;
    const reps = (v.reporters || []).slice().sort((a, b) => a.hostname.localeCompare(b.hostname));
    const RST = { ok: 'Đã kiểm', probes_off: 'Máy tắt kiểm thiết bị', icmp_denied: 'Máy không cho ping', no_lan: 'Không cùng dải mạng', unsupported: 'Không hỗ trợ' };
    const ST_TXT = (s) => (LAN_ST[s] || [s])[0];
    openDrawer(`Thiết bị LAN · ${storeLabel(code)}`, `
      <div class="drawer-actions">${v.unknown ? '<span class="pill no-dot">Không rõ</span>'
        : `<span class="pill no-dot ${v.missing ? 'pill-warn' : 'pill-ok'}">Có mặt ${fmtNum(v.present)} / ${fmtNum(v.ever_seen)}</span>`}
        ${v.lech ? `<span class="pill no-dot">Lệch ${fmtNum(v.lech)}</span>` : ''}</div>
      <section><h3>Thiết bị</h3>${lanLegend()}
        ${order.filter((k) => groups[k]).map((k) => `<h4>${esc(lanTypes[k] || k)}</h4><div class="lan-grid">${groups[k].map(cell).join('')}</div>`).join('')}</section>
      <section><h3>Máy thu ngân ↔ agent</h3>
        <p class="lan-tn"><span>Quét thấy: <strong>${fmtNum(v.tn_scanned)}</strong></span><span>Máy có agent: <strong>${fmtNum(v.tn_agents)}</strong></span>
          <span>Chưa có agent: <strong>${fmtNum(v.tn_no_agent)}</strong></span><span>Máy agent sai IP: <strong>${fmtNum(v.tn_wrong_ip)}</strong></span></p>
        ${v.no_report && v.no_report.length ? `<p class="hint">Máy có agent chưa gửi kết quả kiểm (agent bản cũ hoặc bộ rule chưa có sơ đồ LAN): ${esc(v.no_report.join(', '))}</p>` : ''}</section>
      <section><h3>Máy đã báo</h3><div class="table-wrap"><table>
        <thead><tr><th>Máy</th><th>IP LAN</th><th>Thấy</th><th>Lần báo</th></tr></thead>
        <tbody>${reps.map((r) => `<tr><td><span class="strong mono">${esc(r.hostname || '#' + r.device_id)}</span>
            <span class="sub">${esc(RST[r.state] || r.state)}${r.abnormal ? ' · <strong>nghi lỗi mạng</strong> (thấy ít hơn hẳn máy khác)' : ''}</span></td>
          <td class="mono">${esc(r.lan_ip || '—')}${r.wrong_ip ? '<span class="sub"><strong>Sai IP</strong>: không thuộc IP máy thu ngân nào trong sơ đồ</span>' : ''}</td>
          <td class="mono">${fmtNum(r.seen)} / ${fmtNum(r.checked)}</td>
          <td>${esc(ago(new Date(r.received_at)))}${r.fresh ? '' : '<span class="sub">quá 5 giờ — không tính</span>'}</td></tr>`).join('')
          || '<tr><td colspan="4" class="empty">Chưa máy nào báo.</td></tr>'}</tbody></table></div></section>
      <section><h3>Lịch sử 10 ngày</h3>${(j.changes || []).length ? `<div class="table-wrap"><table>
        <thead><tr><th>Lúc</th><th>Thiết bị</th><th>Đổi</th></tr></thead>
        <tbody>${j.changes.map((c) => `<tr><td>${esc(when(c.at))}</td>
          <td>${esc(c.label || lanTypes[c.type] || c.type)}<span class="sub mono">${esc(c.ip)}</span></td>
          <td>${esc(ST_TXT(c.from))} → <strong>${esc(ST_TXT(c.to))}</strong>${c.by_host ? `<span class="sub">thấy bởi ${esc(c.by_host)}</span>` : ''}</td></tr>`).join('')}</tbody></table></div>`
        : '<p class="hint">Không có thay đổi nào trong 10 ngày.</p>'}</section>`);
  }

  // ---------------------------------------------------------------- thông tin siêu thị
  let storeCache = {}; // mã siêu thị → thông tin (hiện "mã - tên" ở Tổng quan, Cảnh báo, chi tiết máy, Chờ duyệt)
  async function loadStoreCache() {
    try {
      const list = (await getJSON('/admin/v1/stores')).stores || [];
      const m = {};
      list.forEach((x) => { m[x.code] = x; });
      storeCache = m;
      return true;
    } catch { return false; } // chưa có kho thông tin siêu thị: hiện mã như cũ
  }
  const STORE_PEOPLE = [['manager', 'Quản lý'], ['deputy', 'Phó quản lý'], ['leader', 'Trưởng nhóm'], ['deputy_department', 'Phó phòng']];
  // storePeopleKV: dòng Quản lý / Trưởng nhóm của siêu thị cho thẻ máy và Chờ duyệt (thông tin siêu thị đã nạp).
  function storePeopleKV(code) {
    if (!code) return '';
    const i = storeCache[code];
    if (!i) return '<dt>Quản lý / Trưởng nhóm</dt><dd class="sub">chưa có thông tin siêu thị</dd>';
    return `<dt>Quản lý</dt><dd>${esc(i.manager || '—')}</dd><dt>Trưởng nhóm</dt><dd>${esc(i.leader || '—')}</dd>`;
  }
  const storeLabel = (code) => {
    const n = storeCache[code] && storeCache[code].name;
    return n ? `${code} - ${n}` : code;
  };

  // Người trong thông tin siêu thị ghi dạng "mã user - Tên" (ví dụ "100001 - Nguyễn Văn A"). Mã user trùng tên đăng nhập
  // tài khoản web (đăng ký chỉ chữ số) → ghép tài khoản với tên thật và các siêu thị người đó phụ trách.
  const personCode = (v) => {
    const m = /^\s*(\d{3,32})\s*[-–—:]\s*(.*)$/.exec(v || '');
    return m ? { code: m[1], name: m[2].trim() } : null;
  };
  function peopleIndex() {
    const idx = {};
    Object.values(storeCache).forEach((s) => STORE_PEOPLE.forEach(([f]) => {
      const p = personCode(s[f]);
      if (!p) return;
      const e = idx[p.code] || (idx[p.code] = { name: p.name, roles: {} });
      if (!e.name && p.name) e.name = p.name;
      (e.roles[f] || (e.roles[f] = [])).push(s.code);
    }));
    return idx;
  }
  // personInfo: tên thật + vai trò ở các siêu thị (bấm để mở trang Máy đã lọc) của tài khoản / mã user.
  function personInfo(user, idx) {
    const e = idx[user];
    if (!e) return '<span class="sub">không có trong thông tin siêu thị đã nạp</span>';
    const roles = STORE_PEOPLE.filter(([f]) => e.roles[f]).map(([f, label]) => {
      const txt = `${label} ${e.roles[f].length} siêu thị`;
      const param = { manager: 'manager', leader: 'leader' }[f];
      return param ? `<a href="#/may?${param}=${encodeURIComponent(user)}">${esc(txt)}</a>` : esc(txt);
    });
    return `<span class="sub person"><strong>${esc(e.name || '')}</strong>${roles.length ? ` · ${roles.join(' · ')}` : ''}</span>`;
  }

  function storeSummary(code, info) {
    const i = info || {};
    const row = (k, v) => (v ? `<div><dt>${esc(k)}</dt><dd>${esc(v)}</dd></div>` : '');
    const body = [row('Tổ chức', i.organization), row('IP', (i.ips || []).join(', ')),
      ...STORE_PEOPLE.map(([k, l]) => row(l, i[k]))].join('');
    return `<div class="store-info">
      <dl class="store-kv">${body || '<div class="sub-inline">Chưa có thông tin siêu thị.</div>'}</dl>
      ${i.note ? `<p class="store-note">${esc(i.note)}</p>` : ''}
      <div class="store-info-actions"><button type="button" class="btn btn-sm" data-store-edit="${esc(code)}">${can(LV.agentInfo) ? 'Sửa thông tin siêu thị' : 'Xem thông tin siêu thị'}</button>
      ${i.updated_by ? `<span class="sub-inline">sửa lần cuối bởi ${esc(i.updated_by)}</span>` : ''}</div></div>`;
  }

  // editStore: form thông tin siêu thị (giống form quản lý cửa hàng: tên, tổ chức, IP, người phụ trách, ghi chú).
  function editStore(code, stores, done) {
    const i = stores[code] || { code, ips: [] };
    const ro = !can(LV.agentInfo);
    const dis = ro ? ' disabled' : '';
    // Gợi ý từ giá trị đã nhập ở các siêu thị khác (gõ tự do vẫn được).
    const all = Object.values(stores);
    const opts = (keys) => [...new Set(all.flatMap((x) => keys.map((k) => x[k])).filter(Boolean))].sort()
      .map((v) => `<option value="${esc(v)}"></option>`).join('');
    const ipRow = (v) => `<div class="ip-row"><input class="mono" data-ip value="${esc(v)}" placeholder="203.0.113.10" spellcheck="false" autocomplete="off"${dis}>
      ${ro ? '' : '<button type="button" class="btn btn-sm" data-ip-del aria-label="Bỏ IP">×</button>'}</div>`;
    const field = (id, label, val, list) => `<label class="field"><span>${esc(label)}</span>
      <input id="sf-${id}" value="${esc(val || '')}" maxlength="120" autocomplete="off"${list ? ` list="sl-${list}"` : ''}${dis}></label>`;
    openDrawer(`${code}${i.name ? ` - ${i.name}` : ''}`, `
      <form id="store-form" class="store-form" autocomplete="off">
        ${field('name', 'Tên siêu thị', i.name)}
        ${field('organization', 'Tổ chức', i.organization, 'org')}
        <div class="field"><span>IP WAN <small>(IP đầu là IP chính; máy gửi từ các IP này không bị báo "IP lạ")</small></span>
          <div id="sf-ips">${((i.ips || []).length ? i.ips : ['']).map(ipRow).join('')}</div>
          ${ro ? '' : '<button type="button" class="btn btn-sm" id="sf-ip-add">+ Thêm IP</button>'}</div>
        ${STORE_PEOPLE.map(([k, l]) => field(k, l, i[k], 'people')).join('')}
        <label class="field"><span>Ghi chú</span><textarea id="sf-note" rows="4" maxlength="2000"${dis}>${esc(i.note || '')}</textarea></label>
        <datalist id="sl-org">${opts(['organization'])}</datalist>
        <datalist id="sl-people">${opts(STORE_PEOPLE.map(([k]) => k))}</datalist>
        <p class="form-error" id="sf-err" hidden></p>
        ${ro ? `<p class="hint">Cần quyền: ${esc(LEVEL_NAMES[LV.agentInfo])} để sửa.</p>` : `<div class="form-actions">
          <button type="button" class="btn" data-action="close-drawer">Hủy</button>
          <button type="submit" class="btn btn-primary">Lưu</button></div>`}
      </form>`);
    if (ro) return;
    const ips = $('#sf-ips');
    $('#sf-ip-add').addEventListener('click', () => {
      if ($$('[data-ip]', ips).length >= 9) { toast('Tối đa 9 IP mỗi siêu thị'); return; }
      ips.insertAdjacentHTML('beforeend', ipRow(''));
      $$('[data-ip]', ips).pop().focus();
    });
    ips.addEventListener('click', (e) => {
      const b = e.target.closest('[data-ip-del]'); if (!b) return;
      if ($$('[data-ip]', ips).length > 1) b.parentElement.remove(); else $('[data-ip]', ips).value = '';
    });
    $('#store-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const btn = e.submitter; btn.disabled = true;
      const body = { name: $('#sf-name').value, organization: $('#sf-organization').value, note: $('#sf-note').value,
        ips: $$('[data-ip]', ips).map((x) => x.value.trim()).filter(Boolean) };
      STORE_PEOPLE.forEach(([k]) => { body[k] = $(`#sf-${k}`).value; });
      try {
        await postJSON(`/admin/v1/stores/${encodeURIComponent(code)}`, body);
        toast('Đã lưu thông tin siêu thị');
        closeDrawer();
        done();
      } catch (err) {
        const el = $('#sf-err'); el.hidden = false; el.textContent = err.message;
        btn.disabled = false;
      }
    });
  }

  // importStores: nạp thông tin siêu thị từ file .xlsx / .csv (mức 2, như nạp rule):
  // chọn file → ghép cột (tự đoán theo tên, sửa được) → chọn Bổ sung / Ghi đè → xem trước → Nạp.
  const IMPORT_FIELDS = [['code', 'Mã siêu thị (bắt buộc)'], ['name', 'Tên siêu thị'], ['organization', 'Tổ chức'], ['ips', 'IP'],
    ['manager', 'Quản lý'], ['deputy', 'Phó quản lý'], ['leader', 'Trưởng nhóm'], ['deputy_department', 'Phó phòng'], ['note', 'Ghi chú']];

  function importStores(done) {
    const ro = !can(LV.rules);
    openDrawer('Nạp thông tin siêu thị từ file', `
      <section class="import-help">
        <p>File <b>.xlsx</b> (Excel) hoặc <b>.csv</b> (UTF-8), tối đa 5 MB. Dòng đầu là tên cột. Hệ thống tự ghép cột theo tên
          (tiếng Việt có dấu, không dấu hoặc tiếng Anh như Store Code, Store Name, Ip, Manager…); bạn sửa lại ở bảng
          <b>Ghép cột</b> nếu đoán sai. Bắt buộc có cột <b>Mã siêu thị</b>.</p>
        <p><a class="btn btn-sm" href="/admin/v1/stores/template.csv" download>Tải file mẫu (.csv)</a></p>
      </section>
      ${ro ? `<p class="hint">Cần quyền: ${esc(LEVEL_NAMES[LV.rules])} trở lên để nạp file.</p>` : `
      <label class="field"><span>Chọn file</span><input type="file" id="imp-file" accept=".xlsx,.csv,text/csv,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"></label>
      <fieldset class="imp-mode"><legend>Khi ô trong file để trống</legend>
        <label class="check"><input type="radio" name="imp-mode" value="merge" checked> <span><b>Bổ sung</b>: giữ giá trị đang có</span></label>
        <label class="check"><input type="radio" name="imp-mode" value="overwrite"> <span><b>Ghi đè</b>: xóa giá trị đang có (dữ liệu giống y file, chỉ với các cột đã ghép)</span></label>
      </fieldset>
      <div id="imp-map"></div>
      <p class="form-error" id="imp-err" hidden></p>
      <div id="imp-preview"></div>`}`);
    if (ro) return;
    let file = null, mapping = null; // mapping null = để server tự đoán theo tên cột
    const mode = () => ($('input[name="imp-mode"]:checked') || {}).value || 'merge';
    const send = async (apply) => {
      const buf = await file.arrayBuffer();
      const q = new URLSearchParams({ file: file.name, mode: mode() });
      if (mapping) q.set('map', mapping);
      if (apply) q.set('apply', '1');
      const r = await api(`/admin/v1/stores/import?${q}`, { method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: buf });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(j.error || `lỗi ${r.status}`);
      return j;
    };
    const showMap = (headers) => {
      $('#imp-map').innerHTML = `<div class="imp-map"><h3>Ghép cột</h3>
        <div class="table-wrap"><table><thead><tr><th>Cột trong file</th><th>Ghép vào</th></tr></thead><tbody>
        ${headers.map((h) => `<tr><td>${esc(h.name || `(cột ${h.index + 1} không tên)`)}</td><td>
          <select data-col="${h.index}"><option value="">— Bỏ qua —</option>
            ${IMPORT_FIELDS.map(([k, l]) => `<option value="${k}"${h.field === k ? ' selected' : ''}>${esc(l)}</option>`).join('')}</select></td></tr>`).join('')}
        </tbody></table></div></div>`;
    };
    const ST = { new: ['pill-ok', 'Thêm mới'], changed: ['pill-info', 'Thay đổi'], same: ['', 'Không đổi'], error: ['pill-bad', 'Lỗi'] };
    const showPlan = (pl) => {
      const n = pl.new + pl.changed;
      $('#imp-preview').innerHTML = `
        <div class="import-sum">
          <span><b>${fmtNum(pl.total)}</b> dòng</span><span class="pill pill-ok no-dot">${fmtNum(pl.new)} thêm mới</span>
          <span class="pill pill-info no-dot">${fmtNum(pl.changed)} thay đổi</span><span class="pill no-dot">${fmtNum(pl.same)} không đổi</span>
          ${pl.errors ? `<span class="pill pill-bad no-dot">${fmtNum(pl.errors)} lỗi</span>` : ''}
          <span class="pill ${pl.overwrite ? 'pill-warn' : ''} no-dot">${pl.overwrite ? 'Ghi đè' : 'Bổ sung'}</span></div>
        <div class="table-wrap"><table>
          <thead><tr><th class="num">Dòng</th><th>Mã</th><th>Tên</th><th>Kết quả</th></tr></thead>
          <tbody>${pl.rows.map((r) => `<tr><td class="num">${r.row}</td><td class="mono">${esc(r.code || '—')}</td><td>${esc(r.name || '')}</td>
            <td>${pill(ST[r.status])} ${r.error ? `<span class="sub">${esc(r.error)}</span>` : r.changes && r.changes.length ? `<span class="sub">${esc(r.changes.join(', '))}</span>` : ''}</td></tr>`).join('')}</tbody>
        </table></div>
        ${pl.total > pl.rows.length ? `<p class="hint">Hiện ${fmtNum(pl.rows.length)} dòng đầu (lỗi và thay đổi trước).</p>` : ''}
        <div class="form-actions">
          ${pl.errors ? '<span class="form-error">Sửa các dòng lỗi trong file (hoặc ghép cột lại) rồi xem trước lại.</span>'
            : `<button type="button" class="btn btn-primary" id="imp-apply"${n ? '' : ' disabled'}>${n ? `${pl.overwrite ? 'Ghi đè' : 'Nạp'} ${fmtNum(n)} siêu thị` : 'Không có gì để nạp'}</button>`}
        </div>`;
      const b = $('#imp-apply');
      if (b) b.addEventListener('click', async () => {
        if (pl.overwrite && !(await confirmBox('Ghi đè thông tin siêu thị?',
          `<p>Với các cột đã ghép, ô trống trong file sẽ <b>xóa</b> giá trị đang có của ${fmtNum(n)} siêu thị. Không hoàn tác được (nhật ký thao tác vẫn ghi lại).</p>`,
          'Ghi đè', true))) return;
        b.disabled = true;
        try {
          const j = await send(true);
          toast(`Đã nạp ${fmtNum(j.plan.new + j.plan.changed)} siêu thị`);
          closeDrawer();
          done();
        } catch (err) {
          b.disabled = false;
          const e = $('#imp-err'); e.hidden = false; e.textContent = err.message;
        }
      });
    };
    const preview = async () => {
      const errEl = $('#imp-err');
      errEl.hidden = true;
      if (!file) return;
      $('#imp-preview').innerHTML = '<p class="hint">Đang đọc file…</p>';
      try {
        const j = await send(false);
        if (j.plan && j.plan.headers) showMap(j.plan.headers);
        if (j.ok === false) { // chưa có cột mã: cho chọn ở bảng ghép cột
          $('#imp-preview').innerHTML = '';
          errEl.hidden = false; errEl.textContent = j.error;
          return;
        }
        showPlan(j.plan);
      } catch (err) {
        $('#imp-preview').innerHTML = '';
        errEl.hidden = false; errEl.textContent = err.message;
      }
    };
    $('#imp-file').addEventListener('change', (e) => {
      file = e.target.files[0];
      mapping = null;
      $('#imp-map').innerHTML = '';
      $('#imp-preview').innerHTML = '';
      if (file && file.size > 5 * 1024 * 1024) {
        const errEl = $('#imp-err'); errEl.hidden = false; errEl.textContent = 'File quá lớn (tối đa 5 MB).';
        file = null;
        return;
      }
      preview();
    });
    $('#imp-map').addEventListener('change', (e) => {
      if (!e.target.matches('select[data-col]')) return;
      // Một trường chỉ ghép một cột: chọn trường đã dùng ở cột khác thì cột kia về "Bỏ qua".
      $$('#imp-map select[data-col]').forEach((sel) => { if (sel !== e.target && sel.value && sel.value === e.target.value) sel.value = ''; });
      mapping = $$('#imp-map select[data-col]').map((sel) => `${sel.dataset.col}=${sel.value}`).join(',');
      preview();
    });
    $$('input[name="imp-mode"]').forEach((r) => r.addEventListener('change', preview));
  }

  // ruleCell: bộ rule máy báo đang cài (heartbeat gần nhất).
  function ruleCell(r) {
    if (!r) return '<span class="sub">Agent chưa báo</span>';
    if (r.error) return `<span class="pill pill-bad no-dot">Lỗi bộ rule</span>`;
    if (!r.installed) return '<span class="pill no-dot">Chưa cài</span>';
    return `<span class="mono">${esc(r.name)}@${esc(r.version)}</span>
      <span class="sub">${fmtNum(r.active)}/${fmtNum(r.total)} rule chạy trên máy · ${r.scanning ? 'đang quét log' : 'chưa quét'}</span>`;
  }

  const DEV_STATUS = {
    approved: ['pill-ok', 'Đang hoạt động'],
    pending: ['pill-warn', 'Chờ duyệt'],
    rejected: ['', 'Đã từ chối'],
    revoked: ['pill-bad', 'Đã thu hồi'],
  };

  // Dòng thời gian của máy: mỗi giai đoạn OK / cảnh báo / mất liên lạc là một dòng (lưu theo giai đoạn).
  const PERIOD_KIND = {
    ok: ['pill-ok', 'OK'],
    alert: ['pill-bad', 'Cảnh báo'],
    offline: ['pill-warn', 'Mất liên lạc'],
  };
  function fmtDur(ms) {
    const m = Math.max(0, Math.round(ms / 60000));
    if (m < 60) return `${m} phút`;
    const h = Math.floor(m / 60);
    if (h < 48) return `${h} giờ${m % 60 ? ` ${m % 60} phút` : ''}`;
    return `${Math.floor(h / 24)} ngày${h % 24 ? ` ${h % 24} giờ` : ''}`;
  }

  // ---------------------------------------------------------------- xử lý sự cố
  // Sự cố đang mở: Chờ thông tin / Đã gửi report (VẪN MỞ, bắt buộc ghi chú; high vẫn tự đóng khi yên, critical cần
  // người đóng) — hoặc đóng: Đã xử lý / Xác nhận sự cố (đóng nhanh sự cố một lần).
  const HANDLING = { waiting_info: ['pill-warn', 'Chờ thông tin'], reported: ['pill-info', 'Đã gửi report'] };
  const RESOLUTION = { fixed: 'Đã xử lý', confirmed: 'Xác nhận sự cố' };
  function handlingPill(x) {
    const h = HANDLING[x && x.handling];
    if (!h) return '';
    const tip = [x.handling_note, x.handling_by && `${x.handling_by}${x.handling_at ? ` · ${fmtFull(x.handling_at)}` : ''}`].filter(Boolean).join('\n');
    return `<span class="pill ${h[0]} no-dot" title="${esc(tip)}">${esc(h[1])}</span>`;
  }
  // handleIncident: hộp chọn cách xử lý một sự cố (giai đoạn cảnh báo đang mở). Trả true khi đã đổi.
  async function handleIncident(periodId, cur) {
    const opt = (v, label, hint, checked) => `<label class="radio-row"><input type="radio" name="hd-act" value="${v}"${checked ? ' checked' : ''}>
      <span><strong>${esc(label)}</strong><span class="sub">${esc(hint)}</span></span></label>`;
    const shown = confirmBox('Xử lý sự cố', `
      <div class="radio-list">
        ${opt('waiting_info', 'Chờ thông tin', 'Sự cố vẫn mở — chờ siêu thị / người phụ trách phản hồi', cur === 'waiting_info')}
        ${opt('reported', 'Đã gửi report', 'Sự cố vẫn mở — đã báo lên cấp trên / kỹ thuật / nhà cung cấp', cur === 'reported')}
        ${opt('fixed', 'Đã xử lý', 'Đóng sự cố: đã sửa xong', !cur)}
        ${opt('confirmed', 'Xác nhận sự cố', 'Đóng nhanh: sự cố một lần, không cần làm gì thêm', false)}
      </div>
      <label class="field">Ghi chú <span class="sub" id="hd-need">(tùy chọn)</span>
        <input id="hd-note" maxlength="500" placeholder="chờ ai / chờ gì, gửi report cho ai, số phiếu…"></label>
      <p class="hint">Sự cố mức cao vẫn tự đóng khi yên đủ lâu; mức nghiêm trọng cần người đóng.</p>`, 'Lưu');
    // Ghi chú bắt buộc khi sự cố vẫn mở (Chờ thông tin / Đã gửi report).
    const needNote = () => {
      const v = (document.querySelector('input[name="hd-act"]:checked') || {}).value;
      const need = v === 'waiting_info' || v === 'reported';
      $('#hd-need').textContent = need ? '(bắt buộc)' : '(tùy chọn)';
    };
    document.querySelectorAll('input[name="hd-act"]').forEach((r) => r.addEventListener('change', needNote));
    needNote();
    if (!(await shown)) return false;
    const act = (document.querySelector('input[name="hd-act"]:checked') || {}).value;
    const note = (($('#hd-note') && $('#hd-note').value) || '').trim();
    if (!act) return false;
    try {
      if (act === 'waiting_info' || act === 'reported') {
        if (!note) { toast('Cần ghi chú: chờ ai / chờ gì, hoặc gửi report cho ai'); return false; }
        await postJSON(`/admin/v1/periods/${periodId}/handling`, { status: act, note });
        toast(`Đã đặt: ${HANDLING[act][1]}`);
      } else {
        await postJSON(`/admin/v1/periods/${periodId}/resolve`, { note, resolution: act });
        toast(`Đã đóng sự cố: ${RESOLUTION[act]}`);
        refreshAlertCount();
      }
      return true;
    } catch (err) {
      toast(`Không lưu được: ${err.message}`);
      return false;
    }
  }
  // confirmIncident: "Xác nhận sự cố" — đóng nhanh một sự cố một lần (một bước xác nhận, không cần ghi chú).
  // Bấm là đóng luôn, không hỏi lại (sự cố quay lại thì mở cảnh báo mới).
  async function confirmIncident(periodId) {
    try {
      await postJSON(`/admin/v1/periods/${periodId}/resolve`, { resolution: 'confirmed' });
      toast('Đã xác nhận sự cố');
      refreshAlertCount();
      return true;
    } catch (err) {
      toast(`Không lưu được: ${err.message}`);
      return false;
    }
  }
  // handlingLogHTML: lịch sử xử lý trong dòng thời gian.
  function handlingLogHTML(p) {
    const log = p.handling_log || [];
    if (!log.length) return '';
    const label = (to) => (HANDLING[to] ? HANDLING[to][1] : RESOLUTION[to] || to);
    return `<details class="period-rest"><summary class="sub">Lịch sử xử lý (${log.length})</summary><ul class="period-rules">${log.slice().reverse().map((s) =>
      `<li><span class="sub">${esc(fmtFull(s.at))}</span> <strong>${esc(label(s.to))}</strong> · ${esc(s.by)}${s.note ? ` — ${esc(s.note)}` : ''}</li>`).join('')}</ul></details>`;
  }

  function closedText(by, resolution) {
    if (!by) return '';
    if (by === 'auto') return 'tự đóng';
    if (by === 'system') return 'tự chuyển';
    return `${by.replace(/^admin:/, '')} · ${resolution === 'confirmed' ? 'xác nhận sự cố' : 'đã xử lý'}`;
  }
  // statusDiff: những gì đổi so với lần trước (lần đầu: in đủ), dạng dễ đọc.
  const STATUS_LABEL = { os: 'Hệ điều hành', kernel: 'Kernel', agent: 'Agent', rules: 'Bộ rule', ip: 'IP', time_synced: 'Đồng bộ giờ' };
  function flatStatus(c) {
    const out = {};
    if (!c) return out;
    for (const [k, v] of Object.entries(c)) {
      if (k === 'services') for (const [n, st] of Object.entries(v || {})) out[`Dịch vụ ${n}`] = st;
      else if (k === 'raid') for (const [n, st] of Object.entries(v || {})) out[`RAID ${n}`] = st;
      else if (k === 'disks_full') for (const [m, lv] of Object.entries(v || {})) out[`Ổ ${m}`] = `đầy ≥ ${lv}%`;
      else if (k === 'time_synced') out[STATUS_LABEL[k]] = v ? 'có' : 'không';
      else if (v !== '') out[STATUS_LABEL[k] || k] = String(v);
    }
    return out;
  }
  function statusDiff(cur, prev) {
    const a = flatStatus(cur);
    const b = prev ? flatStatus(prev) : null;
    const parts = [];
    for (const [k, v] of Object.entries(a)) if (!b || b[k] !== v) parts.push(`${k}: ${b && b[k] !== undefined ? `${b[k]} → ` : ''}${v}`);
    if (b) for (const k of Object.keys(b)) if (!(k in a)) parts.push(`${k}: bỏ`);
    return parts.join(' · ') || 'không đổi';
  }

  // Giới hạn hiển thị trong chi tiết máy (tránh tràn khi máy có nhiều giai đoạn / dòng log dài).
  const TL_PAGE = 10;       // giai đoạn mỗi lần "Xem thêm"
  const TL_RULES = 3;       // rule hiện sẵn mỗi giai đoạn (còn lại gập)
  const TL_SAMPLE = 160;    // ký tự dòng log mẫu hiện sẵn (dài hơn thì bấm xem cả dòng)
  const TL_CHANGES = 5;     // lần đổi trạng thái hiện sẵn

  function sampleHTML(text) {
    if (!text) return '';
    if (text.length <= TL_SAMPLE) return `<div class="mono hint break-all sample clamp-3">${esc(text)}</div>`;
    return `<details class="sample-more"><summary class="mono hint break-all">${esc(text.slice(0, TL_SAMPLE))}… <span class="sub">(xem cả dòng)</span></summary>
      <div class="mono hint break-all sample-full">${esc(text)}</div></details>`;
  }

  // reload: tải lại trang phía sau khung máy (trang chủ / Cảnh báo) ngay khi đổi trạng thái sự cố,
  // để cảnh báo đã đóng biến mất luôn thay vì chờ luồng thông báo tức thời.
  let tlCtx = null; // dòng thời gian đang hiện trong khung chi tiết máy (luồng tức thời tải lại khi cảnh báo đổi)
  async function loadTimeline(d, shown = TL_PAGE, shownChanges = TL_CHANGES, reload = null) {
    const box = $('#dev-timeline');
    if (!box) return;
    tlCtx = { d, shown, shownChanges, reload };
    let tl;
    let policy = { autoclose_min: 1440, offline_min: 15 };
    try {
      const j = await getJSON(`/admin/v1/devices/${d.id}/periods?limit=${Math.min(shown + 1, 200)}`);
      tl = j.timeline;
      policy = j.policy || policy;
    } catch (err) {
      box.innerHTML = `<h3>Dòng thời gian</h3><p class="hint">Không tải được: ${esc(err.message)}</p>`;
      return;
    }
    if (!$('#dev-timeline') || box !== $('#dev-timeline')) return;
    const hbox = $('#dev-health');
    if (hbox) { hbox.innerHTML = healthSection(tl.status, normHealth(tl.health)); sizeMeters(hbox); }
    const lastSeen = tl.last_seen ? new Date(tl.last_seen) : null;
    const item = (p) => {
      const start = new Date(p.started_at);
      const open = !p.ended_at;
      const end = open ? (lastSeen && lastSeen > start ? lastSeen : new Date()) : new Date(p.ended_at);
      const all = Object.entries(p.rules || {}).sort((a, b) => b[1].count - a[1].count);
      const ruleLi = ([id, r]) => `<li>${healthTitle(id) ? `<strong>${esc(healthTitle(id))}</strong> ` : ''}<span class="mono">${esc(id)}</span> ${pill(SEV[r.severity] || SEV.low)} ×${fmtNum(r.count)}${sampleHTML(r.sample)}</li>`;
      const rest = all.slice(TL_RULES);
      return `<li class="period period-${esc(p.kind)}">
        <div class="period-head">${pill(PERIOD_KIND[p.kind] || ['', p.kind])}
          ${p.severity && p.kind === 'alert' ? pill(SEV[p.severity] || SEV.low) : ''}
          <span class="sub">${esc(fmtTime(start))} → ${open ? '<strong>đang mở</strong>' : esc(fmtTime(end))} · ${esc(fmtDur(end - start))}</span>
          ${p.events ? `<span class="sub">${fmtNum(p.events)} sự kiện</span>` : ''}
          ${p.offline_since ? '<span class="pill pill-warn no-dot">đang mất liên lạc</span>' : ''}
          ${!open && p.closed_by ? `<span class="sub">${esc(closedText(p.closed_by, p.resolution))}</span>` : ''}
          ${open && p.kind === 'alert' ? `${handlingPill(p)}
            <button class="btn btn-sm btn-primary" data-handle="${p.id}" data-cur="${esc(p.handling || '')}"${adminOnly(LV.incidents)}>Xử lý…</button>
            <button class="btn btn-sm" data-confirm-inc="${p.id}"${adminOnly(LV.incidents)}>Xác nhận sự cố</button>
            <span class="sub">${p.severity === 'critical' ? 'chỉ admin đóng' : `tự đóng khi yên ${esc(fmtDur(policy.autoclose_min * 60000))}`}</span>` : ''}
        </div>
        ${all.length ? `<ul class="period-rules">${all.slice(0, TL_RULES).map(ruleLi).join('')}</ul>` : ''}
        ${rest.length ? `<details class="period-rest"><summary class="sub">và ${fmtNum(rest.length)} rule khác</summary>
          <ul class="period-rules">${rest.map(ruleLi).join('')}</ul></details>` : ''}
        ${p.note ? `<p class="hint">Ghi chú: ${esc(p.note)}</p>` : ''}
        ${open && p.handling_note ? `<p class="hint">${esc(HANDLING[p.handling] ? HANDLING[p.handling][1] : '')}: ${esc(p.handling_note)}</p>` : ''}
        ${handlingLogHTML(p)}
      </li>`;
    };
    const changes = tl.status_changes || []; // server trả tối đa 50 lần gần nhất
    const periods = tl.periods.slice(0, shown);
    const morePeriods = tl.periods.length > shown;
    const shownCh = changes.slice(0, shownChanges);
    box.innerHTML = `<h3>Dòng thời gian</h3>
      ${periods.length ? `<ul class="periods">${periods.map(item).join('')}</ul>` : '<p class="hint">Chưa có (máy chưa gửi heartbeat nào).</p>'}
      ${morePeriods ? `<div class="more-row"><button class="btn btn-sm" data-tl-more>Xem thêm ${TL_PAGE} giai đoạn cũ hơn</button></div>` : ''}
      ${shownCh.length ? `<h3>Trạng thái thay đổi</h3><ul class="periods">${shownCh.map((c, i) => `<li><span class="sub">${esc(fmtTime(new Date(c.at)))}</span>
        <div class="hint break-all clamp-3">${esc(statusDiff(c.changes, changes[i + 1] && changes[i + 1].changes))}</div></li>`).join('')}</ul>
        ${changes.length > shownChanges ? `<div class="more-row"><button class="btn btn-sm" data-ch-more>Xem thêm ${Math.min(10, changes.length - shownChanges)} lần đổi</button></div>` : ''}` : ''}`;
    const tlMore = box.querySelector('[data-tl-more]');
    if (tlMore) tlMore.addEventListener('click', () => loadTimeline(d, shown + TL_PAGE, shownChanges, reload));
    const chMore = box.querySelector('[data-ch-more]');
    if (chMore) chMore.addEventListener('click', () => loadTimeline(d, shown, shownChanges + 10, reload));
    box.querySelectorAll('[data-handle]').forEach((b) => b.addEventListener('click', async () => {
      b.disabled = true;
      if (await handleIncident(b.dataset.handle, b.dataset.cur)) { loadTimeline(d, shown, shownChanges, reload); if (reload) reload(); }
      else b.disabled = false;
    }));
    box.querySelectorAll('[data-confirm-inc]').forEach((b) => b.addEventListener('click', async () => {
      b.disabled = true;
      if (await confirmIncident(b.dataset.confirmInc)) { loadTimeline(d, shown, shownChanges, reload); if (reload) reload(); }
      else b.disabled = false;
    }));
  }

  function showDevice(d, reload) {
    if (!d) return;
    // Trang chưa nạp thông tin siêu thị: nạp rồi điền Quản lý / Trưởng nhóm (thẻ vẫn mở ngay).
    if (d.store_code && !storeCache[d.store_code]) {
      loadStoreCache().then(() => {
        const el = $('#dev-people');
        if (el && storeCache[d.store_code]) el.innerHTML = storePeopleKV(d.store_code);
      });
    }
    const when = (t) => (t ? `${fmtTime(new Date(t))} (${ago(new Date(t))})` : '—');
    openDrawer(d.hostname, `
      <div class="drawer-actions">${pill(DEV_STATUS[d.status] || ['', d.status])}${d.store_code ? `<span class="pill no-dot">Siêu thị ${esc(storeLabel(d.store_code))}</span>` : ''}</div>
      <section><h3>Thông tin</h3><dl class="kv">
        <dt>Hostname</dt><dd class="mono">${esc(d.hostname)}</dd>
        <dt>Quy ước tên</dt><dd>${d.hostname_ok ? 'Đúng' : `<span class="pill pill-warn no-dot">Sai</span> ${esc(d.hostname_error || '')}`}</dd>
        <dt>Vị trí</dt><dd class="mono">${esc(d.tn ? `TN${d.tn}${d.role ? ' · ' + d.role : ''}` : '—')}</dd>
        <div id="dev-people" class="contents">${storePeopleKV(d.store_code)}</div>
        <dt>Hệ điều hành</dt><dd>${esc(d.os_version || '—')}</dd>
        <dt>Agent</dt><dd class="mono">${esc(d.agent_version || '—')}</dd>
        <dt>Liên lạc lần cuối</dt><dd>${esc(when(d.last_seen))}</dd>
        ${d.replaces_device ? `<dt>Thay thế cho</dt><dd><button type="button" class="btn btn-sm" data-open-dev="${esc(d.replaces_device)}">Xem lịch sử máy cũ</button>
          <span class="sub">cài lại máy</span></dd>` : ''}
        ${d.replaced_by ? `<dt>Đã được thay bằng</dt><dd><button type="button" class="btn btn-sm" data-open-dev="${esc(d.replaced_by)}">Mở máy mới</button></dd>` : ''}
      </dl></section>
      <section><h3>Bộ rule</h3>${!d.rules ? '<p class="hint">Agent chưa báo (máy chưa gửi heartbeat hoặc agent bản cũ: cập nhật agent).</p>'
        : `<dl class="kv">
        <dt>Trạng thái</dt><dd>${d.rules.error ? `<span class="pill pill-bad no-dot">Lỗi</span> ${esc(d.rules.error)}` : d.rules.installed ? '<span class="pill pill-ok no-dot">Đã cài, chữ ký đúng</span>' : 'Chưa cài bộ nào'}</dd>
        ${d.rules.name ? `<dt>Bộ</dt><dd class="mono">${esc(d.rules.name)}@${esc(d.rules.version)}</dd>` : ''}
        ${d.rules.sha256 ? `<dt>SHA-256</dt><dd class="mono break-all">${esc(d.rules.sha256)}</dd>` : ''}
        ${d.rules.installed ? `<dt>Rule chạy trên máy</dt><dd>${fmtNum(d.rules.active)} / ${fmtNum(d.rules.total)} (rule không khớp applies_to của máy thì bỏ qua)</dd>
        <dt>Quét log</dt><dd>${d.rules.scanning ? 'Đang quét liên tục, sự kiện gửi về server' : 'Chưa quét (agent bản cũ, hoặc không có rule nào chạy trên máy này)'}</dd>` : ''}
      </dl>`}</section>
      <section id="dev-health"><h3>Tình trạng máy</h3><p class="hint">Đang tải…</p></section>
      <section id="dev-timeline"><h3>Dòng thời gian</h3><p class="hint">Đang tải…</p></section>
      <section><h3>Nhận dạng</h3><dl class="kv">
        <dt>Mã khóa</dt><dd class="mono">${esc(d.key_id)}</dd>
        ${d.cert_expires ? `<dt>Chứng chỉ máy</dt><dd>hết hạn ${esc(fmtFull(d.cert_expires))} (còn ${esc(fmtDur(new Date(d.cert_expires) - Date.now()))})${(new Date(d.cert_expires) - Date.now()) < 30 * 86400e3 ? ' <span class="pill pill-warn no-dot">dưới 30 ngày</span>' : ''}</dd>` : ''}
        <dt>Fingerprint</dt><dd class="mono">${esc(d.fingerprint)}</dd>
      </dl></section>
      <section><h3>Mạng</h3><dl class="kv">
        <dt>IP lúc đăng ký</dt><dd class="mono">${esc(d.enroll_ip)}</dd>
        <dt>IP lần cuối</dt><dd class="mono">${esc(d.last_ip || '—')}</dd>
        <dt>IP WAN siêu thị</dt><dd class="mono">${esc(d.store_wan_ip || '—')}</dd>
      </dl></section>
      <section><h3>Lịch sử</h3><dl class="kv">
        <dt>Gửi đăng ký</dt><dd>${esc(when(d.requested_at))}</dd>
        <dt>${d.status === 'approved' ? 'Duyệt' : 'Quyết định'}</dt><dd>${esc(when(d.decided_at))}${d.decided_by ? ` · ${esc(d.decided_by)}` : ''}</dd>
      </dl></section>
      ${d.status === 'approved' ? `<section><h3>Thao tác</h3><div class="drawer-actions">
        <button class="btn btn-sm" data-dev-action="test-ring"${adminOnly(LV.agentInfo)}>${d.test_ring ? 'Bỏ khỏi nhóm thử' : 'Thêm vào nhóm thử'}</button>
        <button class="btn btn-sm btn-danger" data-dev-action="revoke"${adminOnly(LV.agents)}>Thu hồi máy</button>
      </div><p class="hint">${d.test_ring ? 'Máy đang trong nhóm thử: nhận bản agent mới trước các máy khác.' : 'Máy trong nhóm thử nhận bản agent mới trước để kiểm tra.'}</p></section>` : ''}`);

    loadTimeline(d, TL_PAGE, TL_CHANGES, reload);

    // Cài lại máy: mở máy cũ (đã thu hồi) / máy mới thay thế.
    $('#drawer-body').querySelectorAll('[data-open-dev]').forEach((b) => b.addEventListener('click', () => openDeviceById(b.dataset.openDev, reload)));

    $('#drawer-body').querySelectorAll('[data-dev-action="test-ring"]').forEach((b) => b.addEventListener('click', async () => {
      b.disabled = true;
      try {
        await postJSON(`/admin/v1/devices/${d.id}/test-ring`, { on: !d.test_ring });
        toast(d.test_ring ? `Đã bỏ ${d.hostname} khỏi nhóm thử` : `Đã thêm ${d.hostname} vào nhóm thử`);
        closeDrawer();
        if (reload) reload();
      } catch (err) {
        b.disabled = false;
        toast(`Không đổi được: ${err.message}`);
      }
    }));

    $('#drawer-body').querySelectorAll('[data-dev-action="revoke"]').forEach((b) => b.addEventListener('click', async () => {
      const ok = await confirmBox('Thu hồi máy này?',
        `<p>Máy <strong class="mono">${esc(d.hostname)}</strong> sẽ không được gửi dữ liệu nữa. Muốn dùng lại phải cài lại agent (khóa mới) và duyệt lại.</p>`,
        'Thu hồi', true);
      if (!ok) return;
      b.disabled = true;
      try {
        await postJSON(`/admin/v1/devices/${d.id}/revoke`);
        toast(`Đã thu hồi ${d.hostname}`);
        closeDrawer();
        if (reload) reload();
      } catch (err) {
        b.disabled = false;
        toast(`Không thu hồi được: ${err.message}`);
      }
    }));
  }

  // ---------------------------------------------------------------- trang: Cảnh báo
  // Mất liên lạc: trang riêng (không lẫn vào Cảnh báo, không hiện ở Tổng quan); vẫn tính là sự cố trong Báo cáo sự cố.
  const pageOffline = () => pageAlerts('offline');

  // Rule của cảnh báo: rule_ids (mọi rule của giai đoạn, server mới) hoặc 3 rule trong lý do (server cũ).
  const alertRules = (a) => a.rule_ids || (a.reasons || []).map((r) => r.rule);
  // Khóa của một người trong thông tin siêu thị: mã user nếu ghi dạng "mã - Tên", không thì cả chuỗi.
  const personKey = (v) => { const p = personCode(v); return p ? p.code : (v || '').trim(); };
  // User trong dòng log mẫu (log không gửi riêng trường user): người chạy sudo, đăng nhập SSH, su, mở phiên, thêm nhóm…
  const USER_RES = [
    /\bsudo:\s+([\w.@-]+)\s+:/, /\bpkexec\[\d+\]: ([\w.@-]+):/, /\bAccepted \S+ for ([\w.@-]+) from/,
    /\bfor (?:invalid user )?([\w.@-]+) from [0-9a-fA-F.:]+ port/, /\b[Ii]nvalid user ([\w.@-]+) (?:from )?[0-9a-fA-F.:]+/,
    /\bauthenticating user ([\w.@-]+) [0-9a-fA-F.:]+/, /session opened for user ([\w.@-]+?)(?:\(uid=\d+\))? by/,
    /\bNew session \S+ of user ([\w.@-]+)/, /\bSession \S+ of User ([\w.@-]+)/, /\bsu(?:do)?\[?\d*\]?: .*\(to ([\w.@-]+)\) ([\w.@-]+) on/,
    /\buser '?([\w.@-]+)'? added by ([\w.@-]+)/, /\badd '([\w.@-]+)' to (?:shadow )?group/, /\bacct="([^"\s]+)"/,
    /\bnew user: name=([\w.@-]+)/, /\b(?:delete|lock|change) user '?([\w.@-]+)/, /\bpassword changed for ([\w.@-]+)/,
    /\bauthentication failure;.*\buser=([\w.@-]+)/, /\bCRON\[\d+\]: \(([\w.@-]+)\) CMD/,
  ];
  const userCache = new WeakMap();
  const alertUsers = (a) => {
    if (userCache.has(a)) return userCache.get(a);
    const out = new Set();
    (a.reasons || []).forEach((r) => USER_RES.forEach((re) => {
      const m = re.exec(r.sample || '');
      if (m) m.slice(1).forEach((u) => { u = (u || '').replace(/\.+$/, ''); if (u && u !== '(unknown)') out.add(u); });
    }));
    const list = [...out];
    userCache.set(a, list);
    return list;
  };
  // Chuỗi để tìm: máy, siêu thị (cả người phụ trách), loại, rule (mã + tiêu đề), dòng log mẫu, user trong log,
  // ghi chú / người xử lý, chi tiết.
  const alertHaystack = (a, titles) => [a.hostname, a.store_code, storeLabel(a.store_code || ''), KIND[a.kind], a.kind,
    ...STORE_PEOPLE.map(([f]) => (storeCache[a.store_code] || {})[f]),
    ...alertRules(a).flatMap((r) => [r, titles[r]]), ...(a.reasons || []).flatMap((r) => [r.title, r.sample]),
    ...alertUsers(a), a.handling_note, a.handling_by, a.acked_by, a.detail ? JSON.stringify(a.detail) : '']
    .filter(Boolean).join('\n').toLowerCase();

  // Cảnh báo critical (không tự đóng) mà đã yên đủ lâu — không có sự kiện high / critical mới, máy vẫn gửi bình thường:
  // ghi "đã OK" để admin biết có thể xác nhận; mức vẫn là Nghiêm trọng cho tới khi admin xác nhận.
  const criticalOK = (a, pol) => {
    if (a.acked_at || a.kind !== 'event' || a.severity !== 'critical' || !a.quiet_since || a.offline_since) return false;
    const now = Date.now();
    if (a.last_seen && now - new Date(a.last_seen).getTime() > (pol.offline_min || 15) * 60000) return false;
    return now - new Date(a.quiet_since).getTime() >= (pol.critical_ok_min || 1440) * 60000;
  };
  const okQuietHTML = (a, pol) => (criticalOK(a, pol)
    ? `<div class="ok-quiet"><span class="pill pill-ok">Đã OK ${esc(fmtDur(Date.now() - new Date(a.quiet_since).getTime()))}</span>
        <span class="sub-inline">Không có sự kiện nặng mới từ ${esc(fmtFull(a.quiet_since))}, máy vẫn gửi bình thường.
        Vẫn giữ mức Nghiêm trọng: chờ admin xác nhận.</span></div>` : '');

  async function pageAlerts(mode) {
    const offline = mode === 'offline';
    setTitle(offline ? 'Mất liên lạc' : 'Cảnh báo');
    const page = view;
    const state = { sev: '', handling: '', all: false, list: [], page: 0, policy: { autoclose_min: 1440, offline_min: 15 },
      q: '', store: '', person: '', rule: '', titles: {} };
    const AL_PAGE = 30;
    page.innerHTML = `
      ${offline ? `<div class="callout callout-info">Máy quá hạn không gửi gì. Tự đóng khi máy gửi lại; vẫn tính là sự cố trong
        <a href="#/bao-cao-su-co">Báo cáo sự cố</a>. Mất liên lạc không bật thông báo / tiếng báo, chỉ hiện số ở mục này.</div>` : ''}
      <div class="card">
        <div class="toolbar"${offline ? ' hidden' : ''}>
          <div class="chips" id="sev-chips">
            <button class="chip active" data-sev="">Tất cả</button>
            ${Object.entries(SEV).map(([k, [, l]]) => `<button class="chip" data-sev="${k}">${esc(l)}</button>`).join('')}
          </div>
          <select id="al-handling" aria-label="Lọc trạng thái xử lý">
            <option value="">Mọi trạng thái xử lý</option><option value="none">Chưa có trạng thái</option>
            <option value="waiting_info">Chờ thông tin</option><option value="reported">Đã gửi report</option>
            <option value="ok_quiet">Nghiêm trọng đã OK, chờ admin xác nhận</option>
          </select>
          <label class="check"><input type="checkbox" id="al-all"> Hiện cả cảnh báo đã xác nhận</label>
          <span class="count" id="al-count"></span>
        </div>
        ${offline ? '<div class="toolbar"><label class="check"><input type="checkbox" id="al-all-off"> Hiện cả lần đã đóng</label><span class="count" id="al-count-off"></span></div>' : ''}
        <div class="toolbar al-filters">
          <input type="search" id="al-q" placeholder="Tìm hostname, siêu thị, ${offline ? '' : 'rule, user, nội dung log, '}ghi chú…" aria-label="Tìm cảnh báo" autocomplete="off">
          <label class="inline">Siêu thị <input id="al-store" list="dl-al-store" placeholder="mã hoặc tên" autocomplete="off"></label>
          <label class="inline">Quản lý <select id="al-person" aria-label="Lọc theo người quản lý siêu thị"></select></label>
          ${offline ? '' : '<label class="inline">Rule <select id="al-rule" aria-label="Lọc theo rule"></select></label>'}
          <button type="button" class="btn btn-sm" id="al-clear">Xóa lọc</button>
          <datalist id="dl-al-store"></datalist>
        </div>
        <div class="table-wrap"><table>
          <thead><tr><th>Mức</th><th>Máy</th><th>Lý do</th><th class="num hide-sm">Số lần</th><th>Lần cuối</th><th></th></tr></thead>
          <tbody id="al-rows"><tr><td colspan="6" class="empty">Đang tải…</td></tr></tbody></table></div>
        <div class="pager"><span id="al-range"></span><div class="btns">
          <button class="btn btn-sm" id="al-prev">Trước</button><button class="btn btn-sm" id="al-next">Sau</button></div></div>
      </div>`;

    // Cảnh báo thuộc trang này (Cảnh báo / Mất liên lạc), trước khi áp các bộ lọc.
    const base = () => state.list.filter((a) => isOffline(a) === offline && !isIPAlert(a));
    // Lọc siêu thị: chọn từ gợi ý ("mã - tên") hoặc gõ đúng mã thì so đúng mã; gõ khác thì tìm trong mã + tên.
    const storeOK = (a) => {
      const v = state.store.trim();
      if (!v) return true;
      const code = (/^(\d+)(?:\s+-\s+|$)/.exec(v) || [])[1];
      return code ? a.store_code === code : storeLabel(a.store_code || '').toLowerCase().includes(v.toLowerCase());
    };
    // Người phụ trách siêu thị (thông tin siêu thị đã nạp): giá trị "vai trò|mã user".
    const personOK = (a) => {
      if (!state.person) return true;
      const [f, key] = state.person.split('|');
      return personKey((storeCache[a.store_code] || {})[f]) === key;
    };
    const ruleOK = (a) => !state.rule || (state.rule.startsWith('kind:') ? a.kind === state.rule.slice(5) : alertRules(a).includes(state.rule));
    const qOK = (a) => {
      const words = state.q.trim().toLowerCase().split(/\s+/).filter(Boolean);
      if (!words.length) return true;
      const t = alertHaystack(a, state.titles);
      return words.every((w) => t.includes(w));
    };
    const render = () => {
      const all = base().filter((a) => (!state.sev || a.severity === state.sev) &&
        (!state.handling || (state.handling === 'ok_quiet' ? criticalOK(a, state.policy)
          : state.handling === 'none' ? !a.handling : a.handling === state.handling)) &&
        storeOK(a) && personOK(a) && ruleOK(a) && qOK(a));
      const filtered = !!(state.q.trim() || state.store.trim() || state.person || state.rule);
      const pages = Math.max(1, Math.ceil(all.length / AL_PAGE));
      state.page = Math.min(state.page, pages - 1);
      const rows = all.slice(state.page * AL_PAGE, state.page * AL_PAGE + AL_PAGE);
      $(offline ? '#al-count-off' : '#al-count').textContent = (offline ? `${fmtNum(all.length)} máy${state.all ? '' : ' đang mất liên lạc'}`
        : `${fmtNum(all.length)} cảnh báo${state.all ? '' : ' đang mở'}`) + (filtered ? ' (đang lọc)' : '');
      $('#al-range').textContent = all.length > AL_PAGE ? `Trang ${state.page + 1} / ${pages}` : '';
      $('#al-prev').disabled = state.page === 0;
      $('#al-next').disabled = state.page >= pages - 1;
      $('#al-rows').innerHTML = rows.map((a) => `
        <tr${a.device_id ? ` class="clickable" data-dev="${esc(a.device_id)}" title="Bấm để xem tình trạng máy"` : ''}>
          <td>${pill(SEV[a.severity] || SEV.low)}</td>
          <td><span class="strong mono">${esc(a.hostname || '—')}</span>${a.store_code ? `<span class="sub">Siêu thị ${esc(storeLabel(a.store_code))}</span>` : ''}</td>
          <td class="reasons-cell"><div class="reason-kind">${esc(KIND[a.kind] || a.kind)} ${a.acked_at ? '' : handlingPill(a)}</div>${okQuietHTML(a, state.policy)}${!a.acked_at && a.handling_note ? `<div class="sub">${esc(a.handling_note)}</div>` : ''}${offline
            ? `<div class="reason-line">Từ ${esc(fmtFull(a.created_at))} (${esc(ago(new Date(a.created_at)))})${a.acked_at ? '' : `, quá ${esc(fmtDur(state.policy.offline_min * 60000))} không gửi gì`}</div>`
            : reasonsHTML(a, 3)}</td>
          <td class="num hide-sm">${a.occurrences}</td>
          <td>${esc(ago(new Date(a.last_at)))}</td>
          <td class="act-cell">${alertButtons(a)}
            ${!a.acked_at && a.kind === 'event' && !a.period_id ? `<span class="sub">${a.severity === 'critical' ? 'Chỉ admin đóng' : `Tự đóng khi yên ${esc(fmtDur(state.policy.autoclose_min * 60000))}`}</span>` : ''}</td>
        </tr>`).join('') || `<tr><td colspan="6" class="empty">${filtered ? 'Không có cảnh báo nào khớp bộ lọc.'
          : offline ? `Không có máy nào${state.all ? '' : ' đang mất liên lạc'}.` : `Không có cảnh báo${state.all ? '' : ' đang mở'}.`}</td></tr>`;
    };

    // Gợi ý / lựa chọn của bộ lọc lấy từ chính danh sách đang xem (kèm số cảnh báo), nhiều trước.
    const fillFilters = () => {
      const list = base();
      const tally = (keysOf) => {
        const m = new Map();
        list.forEach((a) => new Set(keysOf(a)).forEach((k) => { if (k) m.set(k, (m.get(k) || 0) + 1); }));
        return [...m.entries()].sort((x, y) => y[1] - x[1] || String(x[0]).localeCompare(String(y[0])));
      };
      $('#dl-al-store').innerHTML = tally((a) => [a.store_code]).map(([c]) => `<option value="${esc(storeLabel(c))}"></option>`).join('');
      const keep = (sel, val, opts) => {
        // giá trị đang chọn không còn trong danh sách (cảnh báo đã đóng) vẫn giữ để người dùng thấy mình đang lọc gì
        const has = opts.includes(`value="${esc(val)}"`);
        sel.innerHTML = opts + (val && !has ? `<option value="${esc(val)}">${esc(val)} (0)</option>` : '');
        sel.value = val;
      };
      // Người quản lý / phó / trưởng nhóm / phó phòng của các siêu thị có cảnh báo, nhóm theo vai trò.
      keep($('#al-person'), state.person, '<option value="">Mọi người phụ trách</option>' + STORE_PEOPLE.map(([f, label]) => {
        const names = {};
        const opts = tally((a) => {
          const v = (storeCache[a.store_code] || {})[f];
          const k = personKey(v);
          if (k && !names[k]) names[k] = v.trim();
          return k ? [k] : [];
        }).map(([k, n]) => `<option value="${esc(`${f}|${k}`)}">${esc(names[k])} (${fmtNum(n)})</option>`).join('');
        return opts ? `<optgroup label="${esc(label)}">${opts}</optgroup>` : '';
      }).join(''));
      if (offline) return;
      // Rule nhóm theo mức (nặng trước); mức = mức cao nhất rule đó đã báo trong các cảnh báo đang xem.
      const ruleSev = {};
      list.forEach((a) => alertRules(a).forEach((r) => {
        const sv = (a.rule_severity && a.rule_severity[r]) || ((a.reasons || []).find((x) => x.rule === r) || {}).severity || 'info';
        if (!ruleSev[r] || SEV_RANK[sv] > SEV_RANK[ruleSev[r]]) ruleSev[r] = sv;
      }));
      const ruleTally = tally(alertRules);
      const rules = Object.keys(SEV_RANK).sort((x, y) => SEV_RANK[y] - SEV_RANK[x]).map((sv) => {
        const opts = ruleTally.filter(([r]) => ruleSev[r] === sv).map(([r, n]) => {
          const t = state.titles[r];
          return `<option value="${esc(r)}" class="opt-sev-${esc(sv)}">[${esc((SEV[sv] || ['', 'Thông tin'])[1])}] ${esc(t && t !== r ? `${t} — ${r}` : r)} (${fmtNum(n)})</option>`;
        }).join('');
        return opts ? `<optgroup label="Mức ${esc((SEV[sv] || ['', 'Thông tin'])[1])}">${opts}</optgroup>` : '';
      }).join('');
      const kinds = tally((a) => (a.kind === 'event' ? [] : [a.kind]))
        .map(([k, n]) => `<option value="kind:${esc(k)}">${esc(KIND[k] || k)} (${fmtNum(n)})</option>`).join('');
      keep($('#al-rule'), state.rule, '<option value="">Mọi rule</option>' +
        rules + (kinds ? `<optgroup label="Loại cảnh báo khác">${kinds}</optgroup>` : ''));
    };

    const load = async () => {
      try {
        const [j, stores] = await Promise.all([getJSON(`/admin/v1/alerts${state.all ? '?state=all' : ''}`),
          getJSON('/admin/v1/stores').then((x) => x.stores).catch(() => null)]);
        if (stores) { storeCache = {}; stores.forEach((x) => { storeCache[x.code] = x; }); }
        const sig = String(state.all) + JSON.stringify(j.alerts) + JSON.stringify(stores);
        if (sig === state.sig) return; // không đổi: không vẽ lại
        state.sig = sig;
        state.list = j.alerts;
        state.policy = j.policy || state.policy;
        state.titles = j.rule_titles || {};
      } catch (err) {
        if (page === view) showLoadError(page, err);
        return;
      }
      if (page !== view) return;
      if (!state.all) setAlertCount(state.list);
      fillFilters();
      render();
    };

    $('#sev-chips').addEventListener('click', (e) => {
      const b = e.target.closest('[data-sev]'); if (!b) return;
      state.sev = b.dataset.sev;
      state.page = 0;
      $$('.chip', $('#sev-chips')).forEach((c) => c.classList.toggle('active', c === b));
      render();
    });
    $('#al-all').addEventListener('change', (e) => { state.all = e.target.checked; state.page = 0; load(); });
    if (offline) $('#al-all-off').addEventListener('change', (e) => { state.all = e.target.checked; state.page = 0; load(); });
    $('#al-prev').addEventListener('click', () => { state.page--; render(); });
    $('#al-next').addEventListener('click', () => { state.page++; render(); });
    $('#al-handling').addEventListener('change', (e) => { state.handling = e.target.value; state.page = 0; render(); });
    let typing;
    const onFilter = (key) => (e) => {
      state[key] = e.target.value; state.page = 0;
      clearTimeout(typing); typing = setTimeout(render, key === 'q' ? 150 : 0);
    };
    $('#al-q').addEventListener('input', onFilter('q'));
    $('#al-store').addEventListener('input', onFilter('store'));
    $('#al-person').addEventListener('change', onFilter('person'));
    if (!offline) $('#al-rule').addEventListener('change', onFilter('rule'));
    $('#al-clear').addEventListener('click', () => {
      Object.assign(state, { q: '', store: '', person: '', rule: '', page: 0 });
      $('#al-q').value = ''; $('#al-store').value = '';
      fillFilters(); render();
    });
    $('#al-rows').addEventListener('click', async (e) => {
      if (await alertAction(e.target, () => { state.sig = ''; load(); })) return;
      if (e.target.closest('button')) return;
      // bấm vào dòng (không phải nút): mở tình trạng máy
      const tr = e.target.closest('tr[data-dev]');
      if (tr && !getSelection().toString()) openDeviceById(tr.dataset.dev, load);
    });
    load();
    liveReload = load;
  }

  // ---------------------------------------------------------------- trang: Chờ duyệt
  // Số của mục Chờ duyệt = máy chờ duyệt + máy đã duyệt đang gửi từ IP chưa khai báo.
  function setPendingCount(n) {
    pendingCount = n;
    $('#nav-pending').textContent = (n + ipPendingCount) || '';
  }

  async function refreshPendingCount() {
    try {
      const r = await api('/admin/v1/devices?status=pending');
      if (r.ok) setPendingCount((await r.json()).devices.length);
    } catch { /* bỏ qua: trang Chờ duyệt sẽ báo lỗi rõ */ }
  }

  async function pagePending(soft) {
    setTitle('Chờ duyệt');
    liveReload = () => pagePending(true);
    let page = view;
    soft = soft === true; // route() truyền tham số URL: không phải tải lại mềm
    if (!soft) page.innerHTML = '<p class="hint">Đang tải…</p>';
    let list = [];
    let auto = null; // công tắc duyệt tự động (null = không đọc được, server bản cũ)
    let ipAlerts = []; // cảnh báo "gửi từ IP chưa khai báo" đang mở
    let offlineMin = 15; // hạn mất liên lạc (phút) theo cấu hình server
    try {
      const [r, a] = await Promise.all([api('/admin/v1/devices?status=pending'),
        api('/admin/v1/auto-approve').then((x) => (x.ok ? x.json() : null)).catch(() => null), loadStoreCache(),
        getJSON('/admin/v1/alerts?kind=wan_ip_mismatch').then((x) => {
          ipAlerts = x.alerts || [];
          if (x.policy && x.policy.offline_min) offlineMin = x.policy.offline_min;
        }).catch(() => {})]);
      const j = await r.json();
      if (!r.ok) throw new Error(j.error || r.status);
      list = j.devices;
      auto = a;
    } catch (err) {
      if (page !== view) return;
      page.innerHTML = `<div class="card soon">${ICON.warn}<h2>Không tải được danh sách</h2><p>${esc(err.message)}</p></div>`;
      return;
    }
    if (page !== view) return; // đã chuyển sang trang khác trong lúc tải
    // Máy chờ duyệt gửi từ IP lạ: đã hiện trên thẻ của máy đó; mục riêng chỉ cho máy đã duyệt.
    const pendIds = new Set(list.map((d) => d.id));
    // Chỉ máy đang hoạt động (đã duyệt): máy đã từ chối / thu hồi là thông tin cũ (server bản mới đã lọc, đây chặn thêm).
    const ipList = ipAlerts.filter((a) => !pendIds.has(a.device_id) && (!a.device_status || a.device_status === 'approved'));
    // Máy lâu không gọi về: IP trong cảnh báo là IP lần cuối, có thể đã cũ.
    const ipStale = (a) => a.last_seen && Date.now() - new Date(a.last_seen).getTime() > offlineMin * 60000;
    ipPendingCount = ipList.length;
    setPendingCount(list.length);
    const ipsOf = (code) => (storeCache[code] && storeCache[code].ips) || [];
    // IP → các siêu thị đang khai báo IP đó (IP chính + IP thêm trong thông tin siêu thị).
    const ipOwner = new Map();
    Object.values(storeCache).forEach((st) => (st.ips || []).forEach((ip) => {
      if (!ipOwner.has(ip)) ipOwner.set(ip, []);
      ipOwner.get(ip).push(st.code);
    }));
    const ownersOf = (ip, code) => (ipOwner.get(ip) || []).filter((c) => c !== code);
    const gotOf = (a) => (a.detail && a.detail.got) || '';
    // Dòng giải thích IP lạ: thuộc siêu thị nào khác / chưa khai báo ở đâu, và máy khác cùng gửi từ IP đó.
    const ipMapHTML = (ip, code, others) => {
      const own = ownersOf(ip, code);
      const lines = [own.length
        ? `<div class="ip-map ip-map-other">${ICON.warn}<span>IP <b class="mono">${esc(ip)}</b> đang khai báo cho siêu thị
            <b>${own.map((c) => esc(storeLabel(c))).join(', ')}</b>${code ? `, không phải siêu thị ${esc(storeLabel(code))}` : ''}.
            Có thể hostname sai mã siêu thị, máy đã chuyển sang siêu thị khác, hoặc hai siêu thị dùng chung đường mạng.</span></div>`
        : `<div class="ip-map">IP <b class="mono">${esc(ip)}</b> chưa khai báo cho siêu thị nào (đổi nhà mạng, đường dự phòng, máy mang ra ngoài…).</div>`];
      if (others && others.length) {
        lines.push(`<div class="ip-map">Cùng gửi từ IP này: ${others.map((o) => `<span class="mono">${esc(o.hostname || '—')}</span>${o.store_code && o.store_code !== code ? ` (siêu thị ${esc(storeLabel(o.store_code))})` : ''}`).join(', ')}</div>`);
      }
      return lines.join('');
    };
    const ipOther = ipList.filter((a) => ownersOf(gotOf(a), a.store_code).length).length;
    const sig = JSON.stringify([list, auto, ipList.map((a) => [a.id, a.detail, a.occurrences, ipsOf(a.store_code), ipStale(a)]),
      list.map((d) => ipsOf(d.store_code))]);
    if (soft && sig === softSig.pending) return;
    softSig.pending = sig;
    if (soft) page = swapView();

    const check = (state, text) => `<li class="${state}">${state === 'ok' ? ICON.check : ICON.warn}${esc(text)}</li>`;
    const ipCheck = (d) => {
      if (!d.store_code) return check('warn', 'Chưa biết siêu thị nên chưa so được IP WAN');
      if (!d.store_wan_ip) return check('ok', `Siêu thị chưa có IP WAN: duyệt máy này sẽ đặt ${d.enroll_ip} làm IP WAN`);
      return ipMatch(d)
        ? check('ok', 'IP khớp IP WAN của siêu thị')
        : check('warn', `IP ${d.enroll_ip} chưa khai báo cho siêu thị (${(ipsOf(d.store_code).length ? ipsOf(d.store_code) : [d.store_wan_ip]).join(', ')})`
          + (ownersOf(d.enroll_ip, d.store_code).length ? ` — IP này đang khai báo cho siêu thị ${ownersOf(d.enroll_ip, d.store_code).map(storeLabel).join(', ')}` : ''));
    };
    // IP gửi khớp IP chính hoặc một IP thêm của siêu thị.
    const ipMatch = (d) => d.store_wan_ip === d.enroll_ip || ipsOf(d.store_code).includes(d.enroll_ip);
    const position = (d) => (d.tn ? `TN${d.tn}${d.role ? ' · ' + d.role : ''}` : '—');
    // Máy chờ trùng hostname / vị trí TN với máy đang hoạt động (cài lại máy): gợi ý thay thế, kèm so sánh phần cứng.
    const HW = {
      same: ['ok', 'Cùng phần cứng (serial / MAC khớp): đúng là cài lại máy'],
      partial: ['warn', 'Phần cứng khớp một phần: có thể đã thay linh kiện — kiểm tra trước khi thay'],
      different: ['warn', 'Phần cứng KHÁC: có thể là máy khác hoặc máy mới thay — chỉ thay khi chắc chắn'],
      unknown: ['warn', 'Không so được phần cứng (máy không đọc được serial / MAC)'],
    };
    const replaceBox = (d) => {
      const r = d.replace;
      const [st, txt] = HW[r.hardware] || HW.unknown;
      return `<div class="replace-box">
          <p><strong>Trùng với máy đang hoạt động <span class="mono">${esc(r.hostname)}</span></strong>
            <span class="sub">liên lạc lần cuối ${r.last_seen ? esc(ago(new Date(r.last_seen))) : '—'}</span></p>
          <ul class="checks">${check(st, txt)}
            ${(r.same || []).length ? check('ok', `Giống: ${r.same.join(', ')}`) : ''}
            ${(r.diff || []).length ? check('warn', `Khác: ${r.diff.join(', ')}`) : ''}</ul>
          <p class="sub">Duyệt thường sẽ bị báo trùng. "Duyệt và thay thế" thu hồi máy cũ, duyệt máy này, chuyển nhóm thử và cấu hình riêng;
            lịch sử máy cũ vẫn xem được từ chi tiết máy mới.</p></div>`;
    };
    const autoOn = !!(auto && auto.setting && auto.setting.on);
    const autoCard = auto ? `<div class="card auto-card">
        <div class="card-head"><h2>Duyệt tự động</h2>
          <span class="pill ${autoOn ? 'pill-ok' : ''}">${autoOn ? 'Đang bật' : 'Đang tắt'}</span>
          <button type="button" class="btn btn-sm ${autoOn ? '' : 'btn-primary'}" id="auto-toggle"${adminOnly(LV.agents)}>${autoOn ? 'Tắt' : 'Bật duyệt tự động'}</button></div>
        <div class="card-body">
          <p>${autoOn ? 'Máy' : 'Khi bật, máy'} đủ <b>tất cả</b> điều kiện dưới đây được duyệt ngay lúc gửi đăng ký, hoặc ở lần hỏi lại kế tiếp
            (agent hỏi lại khoảng 5 phút một lần) — ví dụ máy xin trước rồi mới nạp thông tin siêu thị. Thiếu điều kiện nào thì máy chờ người duyệt, kèm lý do.</p>
          <ul class="checks">${auto.rules.map((t) => check('ok', t)).join('')}</ul>
          ${auto.setting.updated_by ? `<p class="sub">Đổi lần cuối: ${esc(auto.setting.updated_by)} · ${esc(ago(new Date(auto.setting.updated_at)))}</p>` : ''}
        </div></div>` : '';

    // Máy đã duyệt gửi từ IP chưa khai báo: thêm IP vào siêu thị (hoặc máy quay về IP cũ) thì tự đóng.
    const ipCard = ipList.length ? `<div class="card ip-card">
        <div class="card-head"><h2>Máy gửi từ IP chưa khai báo</h2><span class="pill pill-warn">${fmtNum(ipList.length)} máy</span>
          ${ipOther ? `<span class="pill pill-bad">${fmtNum(ipOther)} máy gửi từ IP của siêu thị khác</span>` : ''}</div>
        <p class="hint">Máy đã duyệt gọi về từ IP không nằm trong IP WAN đã khai báo của siêu thị (đổi nhà mạng, đường dự phòng, máy bị mang ra
          ngoài…). Đúng là IP của siêu thị thì thêm vào thông tin siêu thị: mục này tự đóng ngay. Máy quay về IP đã khai báo cũng tự đóng.</p>
        <ul class="list">${ipList.map((a) => {
          const got = (a.detail && a.detail.got) || '';
          const ips = ipsOf(a.store_code);
          return `<li><div class="grow">
            <div class="title"><span class="mono clickable" data-ip-dev="${esc(a.device_id)}" title="Xem tình trạng máy">${esc(a.hostname || '—')}</span>
              <span class="sub">Siêu thị ${esc(storeLabel(a.store_code))}</span></div>
            <div>Gửi từ <b class="mono">${esc(got)}</b> · IP khai báo: <span class="mono">${esc((ips.length ? ips : [a.detail && a.detail.expected || '—']).join(', '))}</span></div>
            ${ipMapHTML(got, a.store_code, ipList.filter((x) => x !== a && gotOf(x) === got))}
            <div class="sub">Từ ${esc(ago(new Date(a.created_at)))}${a.occurrences > 1 ? ` · đã đổi IP lạ ${esc(a.occurrences)} lần` : ''}${ipStale(a)
              ? ` · <span class="pill pill-warn">Mất liên lạc ${esc(ago(new Date(a.last_seen)))}</span> IP trên là IP lần cuối gọi về` : ''}</div>
            <div class="item-actions">
              <button type="button" class="btn btn-sm btn-primary" data-ip-add="${esc(a.id)}"${adminOnly(LV.agentInfo)}>Thêm ${esc(got)} vào IP siêu thị</button>
              <button type="button" class="btn btn-sm" data-ip-edit="${esc(a.id)}">Sửa thông tin siêu thị…</button></div>
          </div></li>`;
        }).join('')}</ul></div>` : '';

    page.innerHTML = `${autoCard}${ipCard}
      <p class="hint">Mọi máy kết nối lần đầu đều phải được duyệt (bởi admin${autoOn ? ' hoặc duyệt tự động' : ''}) mới được gửi dữ liệu. Đối chiếu <strong>mã khóa</strong> với kết quả lệnh <span class="mono">scs-agent fingerprint</span> trên máy. Hostname đúng mẫu <span class="mono">mã-TN1-PRI</span>, <span class="mono">mã-TN2-SEC</span>, <span class="mono">mã-TN3</span>…</p>
      ${list.length ? `<div class="cards">${list.map((d) => {
        const ipOk = d.store_code && (!d.store_wan_ip || ipMatch(d));
        return `<div class="card req">
          <div class="req-head"><div><h3 class="mono">${esc(d.hostname)}</h3><span class="sub">${esc(ago(new Date(d.requested_at)))}</span></div>
            ${d.replace ? '<span class="pill pill-warn">Cài lại máy</span>' : !d.hostname_ok ? '<span class="pill pill-bad">Hostname sai</span>' : ipOk ? '<span class="pill pill-ok">Đủ điều kiện</span>' : '<span class="pill pill-warn">Cần kiểm tra</span>'}</div>
          <dl class="kv">
            <dt>Siêu thị</dt><dd>${esc(d.store_code ? storeLabel(d.store_code) : '—')}</dd>
            ${storePeopleKV(d.store_code)}
            <dt>Vị trí</dt><dd>${esc(position(d))}</dd>
            <dt>Mã khóa</dt><dd class="mono">${esc(d.key_id)}</dd>
            <dt>IP gửi</dt><dd class="mono">${esc(d.enroll_ip)}</dd>
            <dt>Hệ điều hành</dt><dd>${esc(d.os_version || '—')}</dd>
            <dt>Agent</dt><dd class="mono">${esc(d.agent_version || '—')}</dd>
          </dl>
          <ul class="checks">
            ${d.hostname_ok ? check('ok', 'Hostname đúng quy ước') : check('warn', d.hostname_error || 'Hostname sai quy ước')}
            ${ipCheck(d)}
            ${autoOn && d.auto_note ? check('warn', `Chưa duyệt tự động: ${d.auto_note}`) : ''}
          </ul>
          ${d.replace ? replaceBox(d) : ''}
          ${d.hostname_ok ? '' : `<label class="store-field">Mã siêu thị (bắt buộc khi hostname sai)
            <input class="store-input" id="store-${d.id}" data-store-for="${d.id}" inputmode="numeric" maxlength="10" placeholder="12345" autocomplete="off"${adminOnly(LV.agents)}></label>`}
          <div class="req-actions">
            <button class="btn btn-danger" data-req="reject" data-id="${d.id}"${adminOnly(LV.agents)}>Từ chối</button>
            ${d.replace ? `<button class="btn btn-primary" data-req="replace" data-id="${d.id}"${adminOnly(LV.agents)}>Duyệt và thay thế</button>`
              : `<button class="btn btn-primary" data-req="approve" data-id="${d.id}"${adminOnly(LV.agents)}>Duyệt</button>`}
          </div></div>`;
      }).join('')}</div>` : `<div class="card soon">${ICON.check}<h2>Không có yêu cầu nào</h2><p>Không có máy nào đang chờ duyệt.</p></div>`}`;

    const tg = $('#auto-toggle', page);
    if (tg) tg.addEventListener('click', async () => {
      const on = !autoOn;
      const ok = await confirmBox(on ? 'Bật duyệt tự động?' : 'Tắt duyệt tự động?', on
        ? `<p>Máy có hostname đúng quy ước, thuộc siêu thị đã có thông tin và gửi từ IP WAN của siêu thị đó sẽ được <b>cấp chứng chỉ không cần người duyệt</b>.
           Nên kiểm IP WAN trong dữ liệu siêu thị đã đúng trước khi bật. Mọi lần duyệt tự động đều ghi nhật ký thao tác.</p>`
        : '<p>Máy mới sẽ chờ người duyệt như trước. Máy đã được duyệt tự động vẫn hoạt động bình thường.</p>',
        on ? 'Bật' : 'Tắt', !on);
      if (!ok) return;
      tg.disabled = true;
      try {
        const r = await api('/admin/v1/auto-approve', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ on }) });
        const j = await r.json().catch(() => ({}));
        if (!r.ok) throw new Error(j.error || `lỗi ${r.status}`);
        toast(on ? 'Đã bật duyệt tự động' : 'Đã tắt duyệt tự động');
        delete softSig.pending;
        pagePending(true);
      } catch (err) {
        tg.disabled = false;
        toast(`Không đổi được: ${err.message}`);
      }
    });

    const reloadPending = async () => { await loadStoreCache(); delete softSig.pending; pagePending(true); };
    page.addEventListener('click', async (e) => {
      const ib = e.target.closest('[data-ip-add],[data-ip-edit],[data-ip-dev]'); if (!ib || ib.disabled) return;
      if (ib.dataset.ipDev) { openDeviceById(ib.dataset.ipDev, reloadPending); return; }
      const a = ipList.find((x) => String(x.id) === (ib.dataset.ipAdd || ib.dataset.ipEdit)); if (!a) return;
      if (ib.dataset.ipEdit) { editStore(a.store_code, storeCache, reloadPending); return; }
      const got = (a.detail && a.detail.got) || '';
      const info = storeCache[a.store_code] || { code: a.store_code, ips: [] };
      const ips = info.ips || [];
      if (!got) return;
      if (ips.length >= 9) { toast('Siêu thị đã đủ 9 IP: mở "Sửa thông tin siêu thị…" để bỏ bớt IP cũ'); return; }
      const ok = await confirmBox('Thêm IP vào siêu thị?',
        `<p>Thêm <b class="mono">${esc(got)}</b> vào IP WAN của siêu thị <b>${esc(storeLabel(a.store_code))}</b>${ips.length ? ` (đang có ${esc(ips.join(', '))})` : ''}.</p>
         ${(() => {
           const own = ownersOf(got, a.store_code);
           return own.length ? `<p class="warn-text">IP này đang khai báo cho siêu thị <b>${own.map((c) => esc(storeLabel(c))).join(', ')}</b>:
             thêm vào sẽ thành IP dùng chung của hai siêu thị. Nếu máy đặt sai mã siêu thị thì sửa hostname thay vì thêm IP.</p>` : '';
         })()}
         <p>Máy của siêu thị gửi từ IP này không bị báo nữa; mục này đóng ngay. Lưu ý: khi bật duyệt tự động, máy mới xin đăng ký từ IP này cũng được duyệt tự động.</p>`,
        'Thêm IP');
      if (!ok) return;
      ib.disabled = true;
      const body = { ips: [...ips, got] };
      ['name', 'organization', 'note', ...STORE_PEOPLE.map(([k]) => k)].forEach((k) => { body[k] = info[k] || ''; });
      try {
        await postJSON(`/admin/v1/stores/${encodeURIComponent(a.store_code)}`, body);
        toast(`Đã thêm ${got} vào IP siêu thị ${storeLabel(a.store_code)}`);
        reloadPending();
      } catch (err) {
        ib.disabled = false;
        toast(`Không thêm được: ${err.message}`);
      }
    });
    page.addEventListener('click', async (e) => {
      const b = e.target.closest('[data-req]'); if (!b || b.disabled) return;
      const d = list.find((x) => String(x.id) === b.dataset.id); if (!d) return;
      const approve = b.dataset.req === 'approve' || b.dataset.req === 'replace';
      const replace = b.dataset.req === 'replace';
      let store = '';
      if (approve && !d.hostname_ok && !replace) {
        store = (page.querySelector(`[data-store-for="${d.id}"]`)?.value || '').trim();
        if (!/^[0-9]{1,10}$/.test(store)) { toast('Nhập mã siêu thị (chỉ gồm chữ số) trước khi duyệt'); return; }
      }
      const ok = await confirmBox(replace ? 'Duyệt và thay thế máy cũ?' : approve ? 'Duyệt máy này?' : 'Từ chối yêu cầu?',
        replace
          ? `<p>Máy cũ <strong class="mono">${esc(d.replace.hostname)}</strong> bị <strong>thu hồi</strong> (chứng chỉ cũ hết dùng được), máy mới
              <strong class="mono">${esc(d.hostname)}</strong> (mã khóa ${esc(d.key_id)}) được duyệt và nhận nhóm thử, cấu hình riêng của máy cũ.</p>
             <p>${esc((HW[d.replace.hardware] || HW.unknown)[1])}.</p>`
          : approve
          ? `<p>Máy <strong class="mono">${esc(d.hostname)}</strong>${store ? ` (siêu thị ${esc(store)})` : ''} sẽ được cấp chứng chỉ ở lần hỏi lại tiếp theo (tối đa khoảng 5 phút) và bắt đầu gửi dữ liệu.</p>`
          : `<p>Yêu cầu của <strong class="mono">${esc(d.hostname)}</strong> bị từ chối; máy sẽ dừng gửi. Muốn dùng lại máy này phải cài lại agent (khóa mới) và duyệt lại.</p>`,
        approve ? 'Duyệt' : 'Từ chối', !approve);
      if (!ok) return;
      b.disabled = true;
      try {
        const r = await api(`/admin/v1/devices/${d.id}/${replace ? 'replace' : approve ? 'approve' : 'reject'}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: replace ? JSON.stringify({ old_id: d.replace.id }) : approve && store ? JSON.stringify({ store_code: store }) : '',
        });
        const j = await r.json().catch(() => ({}));
        if (!r.ok) throw new Error(j.error || `lỗi ${r.status}`);
        toast(replace ? `Đã duyệt ${d.hostname}, thu hồi máy cũ` : approve ? `Đã duyệt ${d.hostname}` : `Đã từ chối ${d.hostname}`);
        delete softSig.pending;
        pagePending(true);
      } catch (err) {
        b.disabled = false;
        toast(`Không ${approve ? 'duyệt' : 'từ chối'} được: ${err.message}`);
      }
    });
  }

  // ---------------------------------------------------------------- trang: Hệ thống
  // ---------------------------------------------------------------- bản server mới (mức 0–1, chỉ đề xuất)
  const UPDATE_SEEN_KEY = 'scs-update-seen';
  let updateInfo = null;
  let updateTimer = 0;

  async function refreshUpdate(notify) {
    const pill = $('#update-pill');
    if (!can(LV.cluster)) { pill.hidden = true; return; }
    try { updateInfo = (await getJSON('/admin/v1/update')).update; } catch { return; }
    const u = updateInfo;
    pill.hidden = !u.available;
    if (!u.available) return;
    pill.textContent = `Có bản mới · ${u.behind} thay đổi`;
    pill.title = `Bản mới ${u.target_desc || u.target}; đang chạy ${u.running}. Bấm để xem danh sách thay đổi.`;
    const key = u.target_desc || String(u.behind);
    if (notify && local.get(UPDATE_SEEN_KEY) !== key) {
      local.set(UPDATE_SEEN_KEY, key);
      toast(`Có bản SCS-Server mới (${u.behind} thay đổi). Xem ở trang Hệ thống.`);
    }
  }

  function updateCard(u) {
    if (!u) return '';
    const when = u.checked ? `kiểm lúc ${esc(fmtFull(u.checked))}` : 'chưa kiểm lần nào';
    let body;
    if (!u.configured) {
      body = `<p class="hint">Chưa có kết quả kiểm tra: timer <code>scs-server-update-check</code> chưa cài hoặc chưa chạy lần nào (cập nhật server bằng menu mục 4 sẽ cài).</p>`;
    } else if (u.outdated) {
      body = `<p class="hint">Server vừa được cập nhật lên <strong>${esc(u.running)}</strong>; đang chờ lần kiểm tra mới (${when}).</p>`;
    } else if (!u.available) {
      body = `<p class="hint">Đang dùng bản mới nhất <strong>${esc(u.running)}</strong> (${when}).</p>`;
    } else {
      const items = u.commits.map((c) => `<li><strong>${esc(c.subject)}</strong>
          <span class="sub">${esc(c.hash)}${c.date ? ` · ${esc(fmtFull(c.date))}` : ''}</span>
          ${c.body && c.body.length ? `<ul>${c.body.map((l) => `<li>${esc(l.replace(/^[-*•]\s*/, ''))}</li>`).join('')}</ul>` : ''}</li>`).join('');
      body = `<p class="hint">Đang chạy <strong>${esc(u.running)}</strong> → bản mới <strong>${esc(u.target_desc || u.target)}</strong>: ${esc(u.behind)} thay đổi (${when}).
          ${u.migrations ? '<strong>Bản mới đổi cấu trúc DB</strong> — lúc cập nhật script tự sao lưu DB trước.' : ''}</p>
        <ul class="update-list">${items}</ul>
        ${u.behind > u.commits.length ? `<p class="hint">… và ${esc(u.behind - u.commits.length)} thay đổi cũ hơn.</p>` : ''}`;
    }
    return `<div class="card" id="update-card">
        <div class="card-head"><h2>Bản cập nhật SCS-Server</h2><span class="sub">Chỉ đề xuất — server không tự cài</span></div>
        ${body}
        ${u.error ? `<p class="hint">Lỗi lần kiểm tra cuối: ${esc(u.error)}</p>` : ''}
        ${u.configured && u.stale ? '<p class="hint">Lần kiểm tra cuối đã quá 2 ngày: xem <code>systemctl status scs-server-update-check.timer</code>.</p>' : ''}
        <p class="hint">Cài bản mới trên máy server: <code>bash server/menu.sh</code> → mục 4 (hoặc <code>bash server/scripts/update.sh</code>) — tự chạy test, sao lưu DB khi cần, lỗi thì quay về bản cũ.
          Kiểm tra lại ngay: <code>sudo systemctl start scs-server-update-check</code>.</p>
      </div>`;
  }

  async function pageSystem() {
    setTitle('Hệ thống');
    if (can(LV.cluster)) await refreshUpdate(false);
    view.innerHTML = `
      ${can(LV.cluster) ? updateCard(updateInfo) : ''}
      <div class="status-grid" id="sys-grid"><div class="card status"><p>Đang kiểm tra…</p></div></div>
      <div class="card" id="cert-card"><p class="hint">Đang đọc chứng chỉ…</p></div>
      <div class="card">
        <div class="card-head"><h2>Cổng dịch vụ</h2></div>
        <div class="table-wrap"><table>
          <thead><tr><th>Cổng</th><th>Dùng cho</th><th class="hide-sm">Ghi chú</th></tr></thead>
          <tbody>
            <tr><td class="mono strong">6222</td><td>Agent: đăng ký, heartbeat, log, rule, cập nhật</td><td class="hide-sm">Mở cho mạng cửa hàng. Bắt buộc chứng chỉ client trừ /v1/enroll.</td></tr>
            <tr><td class="mono strong">5222</td><td>Liên lạc giữa các server trong cụm</td><td class="hide-sm">Chỉ mở khi server đã thuộc một cụm. Chỉ nhận server có khóa trong danh sách cụm.</td></tr>
            <tr><td class="mono strong">7222</td><td>Web quản trị (trang này)</td><td class="hide-sm">Luôn HTTPS. Chỉ VPN hoặc máy server (SCS_ADMIN_ALLOW); IP khác bị đóng kết nối ngay.</td></tr>
          </tbody></table></div>
      </div>
      ${isAdmin() ? `<div class="card">
        <div class="card-head"><h2>Phiên đăng nhập</h2><span class="sub">Mất khi tắt trình duyệt; tự hết theo thời gian sống của tài khoản (mặc định 24 giờ; đăng nhập bằng mã SSH: 24 giờ)</span></div>
        <div class="table-wrap"><table>
          <thead><tr><th>Người dùng</th><th>Quyền</th><th class="hide-sm">IP</th><th class="hide-sm">Đăng nhập lúc</th><th>Hoạt động cuối</th><th>Còn sống</th><th></th></tr></thead>
          <tbody id="sess-rows"><tr><td colspan="7" class="empty">Đang tải…</td></tr></tbody>
        </table></div>
      </div>` : ''}
      <p class="hint" id="sys-updated"></p>`;
    if (isAdmin()) {
      $('#sess-rows').addEventListener('click', onRevokeClick);
      loadSessions();
    }
    getJSON('/admin/v1/server/stats').then((j) => { const c = $('#cert-card'); if (c) c.innerHTML = certCard(j.certs); })
      .catch((err) => { const c = $('#cert-card'); if (c) c.innerHTML = `<p class="hint">Không đọc được hạn chứng chỉ: ${esc(err.message)}</p>`; });
    await refreshSystem();
    refreshTimer = setInterval(refreshSystem, 10000);
  }

  async function refreshSystem() {
    const grid = $('#sys-grid'); if (!grid) return;
    let health = null, ready = null, readyCode = 0;
    try { health = await (await api('/healthz')).json(); } catch { /* server không trả lời */ }
    try { const r = await api('/readyz'); readyCode = r.status; ready = await r.json(); } catch { /* bỏ qua */ }

    const cards = [];
    cards.push(statusCard('Web quản trị', health ? ['pill-ok', 'Đang chạy'] : ['pill-bad', 'Không phản hồi'],
      health ? `Phiên bản ${health.version}` : 'Không gọi được /healthz'));
    const checks = ready?.checks || {};
    const names = { postgres: 'PostgreSQL', nats: 'NATS' };
    Object.keys(checks).forEach((k) => cards.push(statusCard(names[k] || k,
      checks[k] === 'ok' ? ['pill-ok', 'Kết nối tốt'] : ['pill-bad', 'Lỗi kết nối'],
      checks[k] === 'ok' ? 'Truy vấn thử thành công' : 'Chi tiết lỗi nằm trong log server')));
    cards.push(statusCard('Sẵn sàng nhận việc', readyCode === 200 ? ['pill-ok', 'Sẵn sàng'] : ['pill-bad', 'Chưa sẵn sàng'],
      readyCode === 200 ? 'Mọi phụ thuộc hoạt động' : 'Load balancer sẽ bỏ qua node này (/readyz trả 503)'));
    grid.innerHTML = cards.join('');
    $('#sys-updated').textContent = `Tự làm mới mỗi 10 giây · lần cuối ${new Date().toLocaleTimeString('vi-VN')}`;
    setHealthDot(readyCode === 200);
  }

  async function loadSessions() {
    const body = $('#sess-rows'); if (!body) return;
    let list = [];
    try {
      const r = await api('/admin/v1/sessions');
      if (!r.ok) throw new Error(String(r.status));
      list = (await r.json()).sessions || [];
    } catch {
      body.innerHTML = '<tr><td colspan="7" class="empty">Không tải được danh sách phiên.</td></tr>';
      return;
    }
    body.innerHTML = list.map((s) => `
      <tr class="${s.current ? 'current' : ''}">
        <td><span class="strong">${esc(s.name)}</span>${s.current ? '<span class="sub">phiên này</span>' : ''}</td>
        <td>${levelPill(s.level)}${s.account ? '<span class="sub">tài khoản email</span>' : ''}</td>
        <td class="hide-sm mono">${esc(s.ip)}</td>
        <td class="hide-sm">${esc(fmtTime(new Date(s.created)))}</td>
        <td>${esc(ago(new Date(s.last_seen)))}</td>
        <td>${esc(fmtDur(new Date(s.expires) - Date.now()))}<span class="sub">tới ${esc(fmtFull(s.expires))}</span></td>
        <td>${s.current ? '' : `<button class="btn btn-sm btn-danger" data-revoke="${esc(s.id)}" data-name="${esc(s.name)}">Thu hồi</button>`}</td>
      </tr>`).join('') || '<tr><td colspan="7" class="empty">Không có phiên nào.</td></tr>';
  }

  // fmtFull: ngày giờ đầy đủ có năm (hạn phiên, hạn chứng chỉ).
  function fmtFull(v) {
    const d = new Date(v);
    const p = (n) => String(n).padStart(2, '0');
    return `${p(d.getHours())}:${p(d.getMinutes())} ${p(d.getDate())}/${p(d.getMonth() + 1)}/${d.getFullYear()}`;
  }

  function levelPill(l) {
    const cls = l === LV.root ? 'pill-ok' : l === LV.view ? 'pill-info' : 'pill-warn';
    return `<span class="pill ${cls} no-dot">${esc(l)} · ${esc(LEVEL_NAMES[l] ?? '?')}</span>`;
  }

  // ---------------------------------------------------------------- tài khoản (quản trị gốc; mức 1 trong phạm vi 5–7)
  async function refreshAccountCount() {
    const nav = $('#nav-accounts');
    nav.hidden = !canAccounts();
    if (!canAccounts()) return;
    try {
      const j = await getJSON('/admin/v1/accounts');
      const n = (j.accounts || []).filter((a) => a.status === 'pending').length;
      const b = $('#nav-acct-pending');
      b.textContent = n ? String(n) : '';
      b.title = n ? `${n} tài khoản chờ duyệt` : '';
    } catch { /* bỏ qua */ }
  }

  // levelSelect: chỉ hiện các mức người đang xem được cấp (gốc: 1–7; mức 1: 5–7). Server vẫn kiểm lại.
  function levelSelect(id, cur, min = LV.cluster) {
    return `<select id="${esc(id)}" aria-label="Mức quyền">${LEVEL_NAMES.map((n, i) => (i < Math.max(min, 1) ? '' :
      `<option value="${i}"${i === (cur || LV.view) ? ' selected' : ''}>${i} · ${esc(n)}</option>`)).join('')}</select>`;
  }

  // Khóa đăng nhập (IP / thiết bị) — gốc và mức 1 xem và gỡ.
  function blocksCard(blocks) {
    const rows = blocks.map((b) => `<tr>
        <td>${b.kind === 'ip' ? '<span class="pill pill-bad no-dot">IP</span>' : '<span class="pill pill-warn no-dot">Thiết bị</span>'}</td>
        <td class="mono">${esc(b.kind === 'ip' ? b.key : `${b.key.slice(0, 8)}… · ${b.ip}`)}</td>
        <td>${esc(b.reason)}</td>
        <td class="hide-sm">${esc(fmtFull(b.created))}</td>
        <td>${esc(fmtFull(b.until))}<span class="sub">còn ${esc(fmtDur(new Date(b.until) - Date.now()))}</span></td>
        <td class="actions"><button class="btn btn-sm" data-unblock="${esc(b.kind)}" data-key="${esc(b.key)}">Gỡ khóa</button></td></tr>`).join('');
    return `<div class="card">
        <div class="card-head"><h2>Khóa đăng nhập</h2><span class="sub">IP / thiết bị bị chặn đăng nhập, đăng ký và xin mã</span></div>
        <div class="table-wrap"><table>
          <thead><tr><th>Loại</th><th>IP / thiết bị</th><th>Lý do</th><th class="hide-sm">Khóa lúc</th><th>Tới</th><th></th></tr></thead>
          <tbody>${rows || '<tr><td colspan="6" class="empty">Không có khóa nào.</td></tr>'}</tbody>
        </table></div>
        <p class="hint">Sai mã 5 lần liên tiếp cho một tài khoản (cả mã SSH) → khóa 24 giờ. Sai tên / đăng ký sai quá 10 lần trong 24 giờ → khóa 7 ngày.
          IP của siêu thị (IP WAN đã nạp, IP máy đã duyệt gửi về) khóa theo từng trình duyệt; quá 3 trình duyệt bị khóa trong 24 giờ thì khóa cả IP 24 giờ.
          Phiên đang mở không bị ảnh hưởng. Trên máy server: <code>sudo scs-login-code -unlock</code> gỡ mọi khóa.</p>
      </div>`;
  }

  async function pageAccounts(soft) {
    setTitle('Tài khoản');
    soft = soft === true;
    if (!canAccounts()) {
      view.innerHTML = `<div class="card soon">${ICON.warn}<h2>Cần quyền quản trị gốc hoặc mức 1</h2><p>Quản trị gốc (mã lấy qua SSH) duyệt và đặt mọi mức quyền; mức 1 duyệt tài khoản mức 5–7.</p></div>`;
      return;
    }
    const root = isAdmin();
    if (!soft) view.innerHTML = '<p class="hint">Đang tải…</p>';
    let j, sess = [], blocks = [];
    try {
      [j, sess, blocks] = await Promise.all([getJSON('/admin/v1/accounts').then(async (x) => { await loadStoreCache(); return x; }),
        root ? getJSON('/admin/v1/sessions').then((x) => x.sessions || []).catch(() => []) : [],
        getJSON('/admin/v1/login-blocks').then((x) => x.blocks || []).catch(() => [])]);
    } catch (err) { showLoadError(view, err); return; }
    const list = j.accounts || [];
    const minLv = root ? LV.cluster : (j.assign_min || LV.incidents);
    const people = peopleIndex(); // tên đăng nhập (mã user) → tên thật, siêu thị phụ trách
    const openOf = (u) => sess.filter((x) => x.account === u);
    const sessCell = (a) => {
      const h = a.session_hours || 24, n = a.max_sessions || 4, open = openOf(a.username);
      const days = h % 24 === 0 && h >= 24;
      const last = open.reduce((m, x) => Math.max(m, new Date(x.expires).getTime()), 0);
      return `<div class="sess-cfg">
          <input type="number" id="sh-${esc(a.username)}" min="1" max="${days ? 15 : 360}" value="${days ? h / 24 : h}" aria-label="Thời gian sống">
          <select id="su-${esc(a.username)}" aria-label="Đơn vị"><option value="h"${days ? '' : ' selected'}>giờ</option><option value="d"${days ? ' selected' : ''}>ngày</option></select>
          <span class="sub">tối đa</span>
          <input type="number" id="sn-${esc(a.username)}" min="1" max="20" value="${n}" aria-label="Số phiên tối đa"><span class="sub">phiên</span>
          <button class="btn btn-sm" data-acct="session" data-user="${esc(a.username)}">Lưu</button></div>
        <span class="sub">đang mở ${open.length}/${n}${last ? ` · còn sống tới ${esc(fmtFull(last))} (${esc(fmtDur(last - Date.now()))})` : ''}</span>`;
    };
    const pending = list.filter((a) => a.status === 'pending');
    const others = list.filter((a) => a.status !== 'pending');
    const t = (v) => (v ? esc(fmtTime(new Date(v))) : '—');
    view.innerHTML = `
      ${j.email || j.totp ? '' : `<div class="card banner-warn"><p><strong>Server chưa bật đăng nhập bằng tài khoản</strong>: chưa cấu hình gửi mail (SCS_SMTP_*) và chưa có khóa app xác thực (SCS_TOTP_KEY, tự tạo khi cập nhật server bằng menu mục 4).</p></div>`}
      <div class="card">
        <div class="card-head"><h2>Chờ duyệt</h2><span class="sub">Chọn mức quyền rồi duyệt${j.totp ? '; duyệt xong bấm <strong>Tạo mã cài app</strong> và gửi mã cho người đó' : ''}</span></div>
        <div class="table-wrap"><table>
          <thead><tr><th>Tên đăng nhập</th><th>Email</th><th class="hide-sm">Đăng ký lúc</th><th>Mức quyền</th><th></th></tr></thead>
          <tbody id="acct-pending">${pending.map((a) => `<tr>
            <td class="strong">${esc(a.username)}${personInfo(a.username, people)}</td><td class="mono">${esc(a.email || '—')}</td><td class="hide-sm">${t(a.created_at)}</td>
            <td>${levelSelect(`lv-${a.username}`, LV.view, minLv)}</td>
            <td class="actions"><button class="btn btn-sm btn-danger" data-acct="delete" data-user="${esc(a.username)}">Từ chối</button>
              <button class="btn btn-sm btn-primary" data-acct="approve" data-user="${esc(a.username)}">Duyệt</button></td></tr>`).join('')
              || '<tr><td colspan="5" class="empty">Không có tài khoản chờ duyệt.</td></tr>'}</tbody>
        </table></div>
      </div>
      <div class="card">
        <div class="card-head"><h2>Tài khoản</h2><span class="sub">${root ? 'Đổi quyền, khóa hay xóa đều cắt ngay các phiên đang mở của tài khoản đó'
          : 'Mức 1: chỉ thấy và quản lý tài khoản mức 5–7; đổi quyền / khóa cắt ngay phiên đang mở'}</span></div>
        <div class="table-wrap"><table>
          <thead><tr><th>Tên đăng nhập</th><th class="hide-sm">Email</th><th>Trạng thái</th><th>Mức quyền</th>${root ? '<th>Phiên đăng nhập</th>' : ''}<th class="hide-sm">Đăng nhập cuối</th><th></th></tr></thead>
          <tbody>${others.map((a) => `<tr>
            <td class="strong">${esc(a.username)}${personInfo(a.username, people)}<span class="sub">duyệt bởi ${esc(a.approved_by || '—')}</span></td>
            <td class="hide-sm mono">${esc(a.email || '—')}</td>
            <td>${a.status === 'active' ? '<span class="pill pill-ok no-dot">Hoạt động</span>' : '<span class="pill pill-bad no-dot">Đã khóa</span>'}
              ${j.totp ? `<span class="sub">${a.totp ? 'Đã cài app xác thực' : 'Chưa cài app xác thực'}</span>` : ''}</td>
            <td>${levelSelect(`lv-${a.username}`, a.level, minLv)} <button class="btn btn-sm" data-acct="level" data-user="${esc(a.username)}">Đổi</button></td>
            ${root ? `<td>${sessCell(a)}</td>` : ''}
            <td class="hide-sm">${t(a.last_login)}</td>
            <td class="actions">${a.status === 'active'
              ? `<button class="btn btn-sm" data-acct="disable" data-user="${esc(a.username)}">Khóa</button>`
              : `<button class="btn btn-sm" data-acct="enable" data-user="${esc(a.username)}">Mở khóa</button>`}
              ${j.totp && a.status === 'active' ? `<button class="btn btn-sm" data-acct="totp_setup" data-user="${esc(a.username)}">${a.totp ? 'Cài lại app' : 'Tạo mã cài app'}</button>` : ''}
              ${j.totp && a.totp ? `<button class="btn btn-sm btn-danger" data-acct="totp_reset" data-user="${esc(a.username)}">Đặt lại app</button>` : ''}
              ${root ? `<button class="btn btn-sm btn-danger" data-acct="delete" data-user="${esc(a.username)}">Xóa</button>` : ''}</td></tr>`).join('')
              || `<tr><td colspan="${root ? 7 : 6}" class="empty">Chưa có tài khoản nào.</td></tr>`}</tbody>
        </table></div>
        ${root ? '' : '<p class="hint">Xóa tài khoản đang dùng, đặt giới hạn phiên và quản lý tài khoản mức 1–4 cần quản trị gốc.</p>'}
        ${j.totp ? '<p class="hint">App xác thực: <strong>Tạo mã cài app</strong> sinh mã 8 số (hạn 15 phút, dùng một lần) — gửi riêng cho đúng người (Zalo / Teams); người đó vào trang đăng nhập, tab <strong>Cài app</strong>, nhập tên + mã, quét QR bằng Google / Microsoft Authenticator. App cũ vẫn dùng được tới khi cài xong app mới. Mất điện thoại: <strong>Đặt lại app</strong> (xóa khóa, đăng xuất ngay) rồi tạo mã mới.</p>' : ''}
        <p class="hint"${root ? '' : ' hidden'}>Phiên đăng nhập: mỗi phiên sống 1 giờ – 15 ngày tính từ lúc đăng nhập (mặc định 24 giờ, không gia hạn); mỗi tài khoản 1 – 20 phiên cùng lúc (mặc định 4) — đăng nhập thêm thì phiên cũ nhất bị cắt. Đổi giới hạn áp ngay cho phiên đang mở: hạn = lúc đăng nhập + thời gian mới (nới thì phiên đang mở được kéo dài, rút thì phiên quá thời gian mới hết ngay); phiên đăng nhập bằng mã SSH luôn 24 giờ.</p>
      </div>
      <div class="card"><div class="card-head"><h2>Các mức quyền</h2><span class="sub">Số nhỏ = quyền cao; mức trên làm được mọi việc của mức dưới</span></div>
        <ol class="level-list" start="0">${LEVEL_NAMES.map((n, i) => `<li><strong>${esc(n)}</strong>${i === 0 ? ' — chỉ khi đăng nhập bằng mã SSH; duyệt tài khoản mọi mức, đặt quyền, giới hạn phiên, thu hồi phiên'
          : i === 1 ? ' — thêm: duyệt / đổi mức / khóa tài khoản mức 5–7, từ chối đăng ký, gỡ khóa đăng nhập' : ''}</li>`).join('')}</ol>
        <p class="hint">Mức 1 chỉ cấp được tối đa mức 5 (Xác nhận sự cố), không đụng tới tài khoản mức 1–4 và không tự sửa tài khoản của mình; server kiểm lại mọi thao tác.</p></div>
      ${blocksCard(blocks)}`;
    view.addEventListener('click', onAccountClick);
    view.addEventListener('click', onUnblockClick);
    refreshAccountCount();
  }

  async function onAccountClick(e) {
    const b = e.target.closest('[data-acct]'); if (!b) return;
    const user = b.dataset.user, act = b.dataset.acct;
    const sel = document.getElementById(`lv-${user}`);
    const level = sel ? Number(sel.value) : 0;
    let limits = null;
    if (act === 'session') {
      const v = Number(document.getElementById(`sh-${user}`)?.value || 0);
      const unit = document.getElementById(`su-${user}`)?.value;
      const n = Number(document.getElementById(`sn-${user}`)?.value || 0);
      const hours = unit === 'd' ? v * 24 : v;
      if (!Number.isInteger(v) || !Number.isInteger(n) || hours < 1 || hours > 360 || n < 1 || n > 20) {
        toast('Thời gian sống 1 giờ – 15 ngày (số nguyên), số phiên 1 – 20');
        return;
      }
      limits = { session_hours: hours, max_sessions: n };
    }
    const titles = {
      approve: ['Duyệt tài khoản?', `<p>Tài khoản <strong>${esc(user)}</strong> sẽ đăng nhập được với quyền <strong>${esc(level)} · ${esc(LEVEL_NAMES[level])}</strong>.</p>`, 'Duyệt', false],
      level: ['Đổi mức quyền?', `<p><strong>${esc(user)}</strong> → <strong>${esc(level)} · ${esc(LEVEL_NAMES[level])}</strong>. Phiên đang mở của tài khoản bị đăng xuất.</p>`, 'Đổi', false],
      disable: ['Khóa tài khoản?', `<p><strong>${esc(user)}</strong> bị đăng xuất ngay và không đăng nhập được tới khi mở khóa.</p>`, 'Khóa', true],
      enable: ['Mở khóa tài khoản?', `<p><strong>${esc(user)}</strong> đăng nhập lại được với mức quyền cũ.</p>`, 'Mở khóa', false],
      totp_setup: ['Tạo mã cài app xác thực?', `<p>Sinh mã cài đặt cho <strong>${esc(user)}</strong> (hạn 15 phút, dùng một lần). Chỉ gửi mã cho đúng người đó: ai có mã trong 15 phút này cài được app cho tài khoản.</p>`, 'Tạo mã', false],
      totp_reset: ['Đặt lại app xác thực?', `<p>Xóa khóa app xác thực của <strong>${esc(user)}</strong> và đăng xuất ngay. Muốn đăng nhập lại phải tạo mã cài app mới.</p>`, 'Đặt lại', true],
      delete: ['Xóa tài khoản?', `<p>Xóa hẳn <strong>${esc(user)}</strong>. Muốn dùng lại thì phải đăng ký lại.</p>`, 'Xóa', true],
      session: ['Đổi giới hạn phiên?', limits ? `<p><strong>${esc(user)}</strong>: mỗi phiên sống <strong>${esc(fmtDur(limits.session_hours * 3600e3))}</strong>, tối đa <strong>${esc(limits.max_sessions)}</strong> phiên cùng lúc.
        Áp ngay cho phiên đang mở: hạn tính lại từ lúc đăng nhập (nới thì được kéo dài, phiên nào quá thời gian mới thì hết), thừa phiên thì cắt phiên cũ nhất. Phiên còn lại không bị đăng xuất.</p>` : '', 'Lưu', false],
    }[act];
    if (!titles || !(await confirmBox(...titles))) return;
    b.disabled = true;
    try {
      const r = await postJSON(`/admin/v1/accounts/${encodeURIComponent(user)}`, { action: act, level, ...(limits || {}) });
      if (act === 'totp_setup' && r.setup_code) {
        const c = r.setup_code;
        infoBox('Mã cài app xác thực', `<p>Tài khoản <strong>${esc(user)}</strong>:</p>
          <p class="setup-code mono">${esc(c.slice(0, 4))} ${esc(c.slice(4))}</p>
          <p>Hạn ${esc(Math.round((r.expires_s || 900) / 60))} phút, dùng một lần. Gửi riêng cho người đó; họ mở trang đăng nhập → tab <strong>Cài app</strong> → nhập tên đăng nhập và mã này → quét QR bằng app xác thực.</p>
          <p class="hint">Mã chỉ hiện lần này, server không lưu mã (chỉ lưu dấu băm).</p>`);
      } else toast('Đã lưu.');
    } catch (err) {
      toast(`Không lưu được: ${err.message}`);
    }
    pageAccounts(true);
  }

  async function onUnblockClick(e) {
    const b = e.target.closest('[data-unblock]'); if (!b) return;
    const what = b.dataset.unblock === 'ip' ? `IP <strong>${esc(b.dataset.key)}</strong>` : 'thiết bị này';
    if (!(await confirmBox('Gỡ khóa đăng nhập?', `<p>${what} đăng nhập / đăng ký lại được ngay; các lần nhập sai đã đếm được xóa.</p>`, 'Gỡ khóa', false))) return;
    b.disabled = true;
    try {
      await postJSON('/admin/v1/login-blocks/remove', { kind: b.dataset.unblock, key: b.dataset.key });
      toast('Đã gỡ khóa.');
    } catch (err) {
      toast(`Không gỡ được: ${err.message}`);
    }
    pageAccounts(true);
  }

  async function onRevokeClick(e) {
    const b = e.target.closest('[data-revoke]'); if (!b) return;
    const ok = await confirmBox('Thu hồi phiên đăng nhập?',
      `<p>Phiên của <strong>${esc(b.dataset.name)}</strong> sẽ bị đăng xuất ngay.</p>`, 'Thu hồi', true);
    if (!ok) return;
    const r = await api(`/admin/v1/sessions/${encodeURIComponent(b.dataset.revoke)}/revoke`, { method: 'POST' });
    toast(r.ok ? 'Đã thu hồi phiên.' : `Không thu hồi được (${r.status}).`);
    loadSessions();
  }

  function statusCard(title, state, desc) {
    return `<div class="card status"><div class="row"><h3>${esc(title)}</h3>${pill(state)}</div><p>${esc(desc)}</p></div>`;
  }

  function setHealthDot(ok) {
    const dot = $('#nav-health');
    dot.className = `dot ${ok ? 'ok' : 'bad'}`;
    dot.title = ok ? 'Hệ thống sẵn sàng' : 'Có phụ thuộc chưa sẵn sàng';
  }

  // ---------------------------------------------------------------- trang: Agent (cập nhật + cấu hình)
  // Bản agent server giữ, phát hành cho nhóm thử rồi cho tất cả; cấu hình agent theo cấp
  // (chung / siêu thị / máy). Agent nhận cả hai qua heartbeat (5–30 phút).
  const splitList = (s) => s.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);

  // ---- Thống kê agent: tiến độ phát hành, phân bố phiên bản, bộ rule, bảng theo trạng thái máy.
  const pct = (n, total) => (total ? (100 * n) / total : 0);
  const pctStr = (n, total) => `${(Math.round(pct(n, total) * 10) / 10).toLocaleString('vi-VN')}%`;

  // rolloutChart: số máy đã lên bản mới theo thời gian (trục trái: số máy, phải: %), kèm đường dự kiến.
  function rolloutChart(points, total) {
    const W = 1000, H = 250, L = 52, R = 48, T = 14, B = 28;
    const t0 = new Date(points[0].at).getTime(), tl = new Date(points[points.length - 1].at).getTime();
    const last = points[points.length - 1];
    const goal = last.total || total;
    // Dự kiến: tốc độ trung bình 2 giờ gần nhất (hoặc cả khoảng nếu ngắn hơn).
    const ref = points.find((p) => new Date(p.at).getTime() >= tl - 2 * 3600e3) || points[0];
    const rate = (last.on_target - ref.on_target) / Math.max(1, tl - new Date(ref.at).getTime()); // máy / ms
    const left = Math.max(0, goal - last.on_target);
    let tEnd = left > 0 && rate > 0 ? tl + left / rate : null;
    if (tEnd && tEnd - t0 > 7 * 86400e3) tEnd = null; // quá xa: không vẽ dự kiến
    const t1 = Math.max(tl, tEnd || tl, t0 + 3600e3);
    const yMax = Math.max(1, total, ...points.map((p) => p.total));
    const X = (t) => L + ((t - t0) / Math.max(1, t1 - t0)) * (W - L - R);
    const Y = (v) => T + (1 - v / yMax) * (H - T - B);
    const hm = (t) => { const d = new Date(t); return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`; };
    const tick = (t) => (t1 - t0 > 2 * 86400e3 ? `${new Date(t).getDate()}/${new Date(t).getMonth() + 1}` : hm(t));
    let g = '';
    for (let i = 0; i <= 4; i++) {
      const y = Y((yMax * i) / 4);
      g += `<line class="ch-grid" x1="${L}" x2="${W - R}" y1="${y.toFixed(1)}" y2="${y.toFixed(1)}"/>`
        + `<text class="ch-ax" x="${L - 6}" y="${(y + 3.5).toFixed(1)}" text-anchor="end">${esc(fmtNum(Math.round((yMax * i) / 4)))}</text>`
        + `<text class="ch-ax" x="${W - R + 6}" y="${(y + 3.5).toFixed(1)}">${i * 25}%</text>`;
    }
    for (let i = 0; i <= 6; i++) {
      const t = t0 + ((t1 - t0) * i) / 6;
      g += `<text class="ch-ax" x="${X(t).toFixed(1)}" y="${H - 8}" text-anchor="middle">${esc(tick(t))}</text>`;
    }
    const line = points.map((p, i) => `${i ? 'L' : 'M'}${X(new Date(p.at).getTime()).toFixed(1)} ${Y(p.on_target).toFixed(1)}`).join('');
    const xl = X(tl), yl = Y(last.on_target);
    g += `<path class="fl-area" d="${line}L${xl.toFixed(1)} ${Y(0).toFixed(1)}L${X(t0).toFixed(1)} ${Y(0).toFixed(1)}Z"/><path class="fl-line" d="${line}"/>`;
    if (tEnd) {
      g += `<line class="fl-est" x1="${xl.toFixed(1)}" y1="${yl.toFixed(1)}" x2="${X(tEnd).toFixed(1)}" y2="${Y(goal).toFixed(1)}"/>`
        + `<text class="ch-ax" x="${Math.min(X(tEnd), W - R - 4).toFixed(1)}" y="${(Y(goal) + 16).toFixed(1)}" text-anchor="end">dự kiến xong khoảng ${esc(fmtTime(new Date(tEnd)))}</text>`;
    }
    const right = xl > W - 280;
    g += `<circle class="fl-dot" cx="${xl.toFixed(1)}" cy="${yl.toFixed(1)}" r="5"/>`
      + `<text class="fl-lbl" x="${(right ? xl - 10 : xl + 10).toFixed(1)}" y="${(yl < T + 30 ? yl + 20 : yl - 10).toFixed(1)}" text-anchor="${right ? 'end' : 'start'}">`
      + `${esc(`${fmtNum(last.on_target)} máy · ${pctStr(last.on_target, last.total)} (${hm(tl)})`)}</text>`;
    return { svg: `<svg class="fl-chart" viewBox="0 0 ${W} ${H}" role="img" aria-label="Tiến độ cập nhật">${g}</svg>`, tEnd };
  }

  function fleetHTML(f) {
    const ro = f.target || {}, dl = f.downloads, target = ro.all || ro.test;
    const fails = dl && target ? (dl.failures[target] || 0) : 0;
    const left = Math.max(0, f.approved - f.on_target);
    let chart = '', tEnd = null;
    if (ro.all && f.progress.length >= 2) ({ svg: chart, tEnd } = rolloutChart(f.progress, f.approved));
    const slots = dl ? Array.from({ length: dl.slots }, (_, i) => `<span class="${i < dl.in_use ? 'on' : ''}"></span>`).join('') : '';
    const VC = ['c-ok', 'c-warn', 'c-bad', 'c-info', 'c-faint'];
    let k = 0;
    const vers = f.versions.map((v) => ({ ...v, color: v.version && v.version === target ? VC[0] : !v.version ? VC[4] : VC[1 + Math.min(k++, 2)] }));
    const rules = [['Có rule, đang quét', f.rules.scanning, 'c-ok'], ['Có rule, chưa quét', f.rules.installed, 'c-info'],
      ['Chưa có rule', f.rules.none, 'c-warn'], ['Agent cũ, không báo', f.rules.not_reported, 'c-faint']];
    const withRules = f.rules.scanning + f.rules.installed;
    let a = -90;
    const P = (ang) => [80 + 62 * Math.cos((ang * Math.PI) / 180), 80 + 62 * Math.sin((ang * Math.PI) / 180)].map((v) => v.toFixed(2)).join(',');
    const donut = f.approved ? rules.map(([, n, c]) => {
      if (!n) return '';
      const sweep = Math.min(359.9, (360 * n) / f.approved), b = a + sweep;
      const d = `<path d="M${P(a)} A62,62 0 ${sweep > 180 ? 1 : 0} 1 ${P(b - (sweep > 2 && sweep < 359 ? 0.8 : 0))}" class="fl-arc ${c}"/>`;
      a = b;
      return d;
    }).join('') : '';
    const GROUP = { pending: ['pill-warn', 'Mới — chờ duyệt'], active: ['pill-ok', 'Đang hoạt động'],
      offline: ['pill-bad', `Mất liên lạc (> ${f.rules.offline_min} phút)`], closed: ['', 'Từ chối / thu hồi'] };
    const cell = (v) => `<td class="num">${v == null ? '—' : fmtNum(v)}</td>`;
    const row = (g) => `${cell(g.total)}${cell(g.on_target)}${cell(g.not_updated)}${cell(g.rules)}${cell(g.no_rules)}`;
    const mbpsNow = dl ? (Math.round(dl.now_mbps * 10) / 10).toLocaleString('vi-VN') : '';
    return `
      <div class="grid-kpi fl-kpi">
        ${kpi(target ? `Đã lên bản ${target}` : 'Bản đang phát hành', target ? fmtNum(f.on_target) : '—', target ? `${pctStr(f.on_target, f.approved)} máy đã duyệt` : 'chưa phát hành bản nào', target ? 'is-ok' : '')}
        ${kpi('Chưa cập nhật', target ? fmtNum(left) : '—', target ? 'chờ lượt tải ở heartbeat sau' : '', target && left ? 'is-warn' : '')}
        ${kpi('Đang tải', dl ? `${dl.in_use} / ${dl.slots}` : '—', dl ? `${mbpsNow} Mbit/s · giới hạn ${fmtNum(dl.limit_mbps)} Mbit/s` : 'cổng agent chạy tiến trình khác')}
        ${kpi('Tải / kiểm chữ ký lỗi', target ? fmtNum(fails) : '—', 'agent tự thử lại sau 1 giờ', fails ? 'is-bad' : '')}
        ${kpi('Máy mới chờ duyệt', fmtNum(f.pending), 'duyệt xong mới được cập nhật', f.pending ? 'is-warn' : '')}
      </div>
      <div class="card">
        <div class="card-head"><h2>Tiến độ cập nhật</h2><span class="sub">${ro.all ? `số máy và % máy đã duyệt chạy bản <span class="mono">${esc(ro.all)}</span>, 5 phút một mốc` : 'chưa phát hành bản nào cho tất cả máy'}</span>
          ${dl ? `<div class="fl-slots-wrap"><div class="fl-slots" title="lượt tải đang dùng">${slots}</div><span class="sub">${dl.in_use}/${dl.slots} lượt tải</span></div>` : ''}</div>
        ${chart ? `<div class="fl-chart-wrap">${chart}</div>
          <p class="hint">Trục trái: số máy · trục phải: % máy đã duyệt.${tEnd ? ' Đường chấm: dự kiến theo tốc độ 2 giờ gần nhất.' : ''}
            Tối đa ${dl ? dl.slots : '—'} máy tải cùng lúc (bản agent, bộ rule, chứng chỉ máy mới), tổng ≤ ${dl ? fmtNum(dl.limit_mbps) : '—'} Mbit/s; máy chưa tới lượt vẫn chạy cái đang có và xin lại ở lần gọi sau.</p>`
          : `<p class="hint">${ro.all ? 'Đang gom số liệu: biểu đồ hiện sau 2 mốc (khoảng 10 phút).' : 'Phát hành một bản cho "Tất cả máy" để theo dõi tiến độ.'}</p>`}
      </div>
      <div class="grid-2 fl-two">
        <div class="card">
          <div class="card-head"><h2>Phân bố phiên bản</h2><span class="sub">máy đã duyệt, theo heartbeat gần nhất</span></div>
          ${f.approved ? `<div class="fl-prog">${vers.map((v) => `<i class="${v.color}" data-p="${pct(v.devices, f.approved).toFixed(2)}" title="${esc(v.version || 'chưa báo')}"></i>`).join('')}</div>` : ''}
          <div class="table-wrap"><table>
            <thead><tr><th>Phiên bản</th><th class="num">Số máy</th><th class="num">%</th><th class="hide-sm"></th></tr></thead>
            <tbody>${vers.map((v) => `<tr><td>${v.version ? `<span class="mono">${esc(v.version)}</span>` : 'Chưa báo phiên bản'}${v.version && v.version === target ? ' <span class="pill pill-ok no-dot">đang phát hành</span>' : ''}</td>
              <td class="num">${fmtNum(v.devices)}</td><td class="num">${pctStr(v.devices, f.approved)}</td>
              <td class="hide-sm"><span class="fl-mini"><i class="${v.color}" data-p="${pct(v.devices, f.approved).toFixed(2)}"></i></span></td></tr>`).join('') || '<tr><td colspan="4" class="empty">Chưa có máy nào được duyệt.</td></tr>'}
            </tbody></table></div>
        </div>
        <div class="card">
          <div class="card-head"><h2>Bộ rule</h2><span class="sub">máy đã duyệt, theo heartbeat gần nhất</span></div>
          <div class="fl-rules">
            <svg class="fl-donut" viewBox="0 0 160 160" role="img" aria-label="Tỷ lệ máy có rule">
              <circle class="fl-arc fl-track" cx="80" cy="80" r="62"/>${donut}
              <text class="fl-dval" x="80" y="84" text-anchor="middle">${esc(pctStr(withRules, f.approved))}</text><text class="ch-ax" x="80" y="102" text-anchor="middle">có rule</text></svg>
            <table><tbody>${rules.map(([l, n, c]) => `<tr><td class="fl-rl"><i class="fl-sw ${c}"></i>${esc(l)}</td><td class="num">${fmtNum(n)}</td><td class="num">${pctStr(n, f.approved)}</td></tr>`).join('')}</tbody></table>
          </div>
        </div>
      </div>
      <div class="card">
        <div class="card-head"><h2>Thống kê theo trạng thái</h2><span class="sub">mọi máy, kể cả chờ duyệt${target ? '; "Bản mới" = bản đang phát hành cho nhóm của máy' : ''}</span></div>
        <div class="table-wrap"><table>
          <thead><tr><th>Trạng thái máy</th><th class="num">Tổng</th><th class="num">Bản mới</th><th class="num">Chưa cập nhật</th><th class="num">Có rule</th><th class="num">Chưa có rule</th></tr></thead>
          <tbody>${f.groups.map((g) => (g.key === 'approved'
            ? `<tr class="fl-total"><td>Tổng máy đã duyệt</td>${row(g)}</tr>`
            : `<tr><td>${pill(GROUP[g.key])}</td>${row(g)}</tr>`)).join('')}
          </tbody></table></div>
        <p class="hint">Máy chờ duyệt chưa gửi heartbeat nên chưa biết bộ rule; phiên bản là bản lúc đăng ký. Số lỗi tải tính từ lúc server khởi động.</p>
      </div>
      <div class="card">
        <div class="card-head"><h2>Chứng chỉ máy</h2><span class="sub">hạn 90 ngày; agent bản mới tự gia hạn khi còn dưới 30 ngày (qua lượt tải)</span></div>
        <div class="table-wrap"><table><tbody>
          <tr><td>${pill(f.certs.expired ? ['pill-bad', 'Đã hết hạn'] : ['', 'Đã hết hạn'])}</td><td class="num">${fmtNum(f.certs.expired)}</td><td class="sub">máy không gửi được tới khi gia hạn (agent bản cũ: phải cài lại)</td></tr>
          <tr><td>${pill(f.certs.soon ? ['pill-warn', 'Còn dưới 30 ngày'] : ['', 'Còn dưới 30 ngày'])}</td><td class="num">${fmtNum(f.certs.soon)}</td><td class="sub">agent bản mới đang tự gia hạn</td></tr>
          <tr><td>${pill(['', 'Không rõ hạn'])}</td><td class="num">${fmtNum(f.certs.unknown)}</td><td class="sub">chưa cấp chứng chỉ hoặc không có trong nhật ký</td></tr>
          <tr><td>Hạn sớm nhất</td><td class="num" colspan="2">${f.certs.next ? `${esc(fmtFull(f.certs.next))} (còn ${esc(fmtDur(new Date(f.certs.next) - Date.now()))})` : '—'}</td></tr>
        </tbody></table></div>
      </div>`;
  }

  async function pageAgent() {
    setTitle('Agent: cập nhật và cấu hình');
    const page = view;
    page.innerHTML = '<p class="hint">Đang tải…</p>';
    let rel, cfg, devices, fleet;
    try {
      [rel, cfg, devices, fleet] = await Promise.all([
        getJSON('/admin/v1/agent/releases'),
        getJSON('/admin/v1/agent/config'),
        getJSON('/admin/v1/devices?status=approved&fields=brief').then((j) => j.devices),
        getJSON('/admin/v1/agent/fleet').then((j) => j.fleet).catch(() => null), // server bản cũ: bỏ phần thống kê
      ]);
    } catch (err) {
      if (page === view) showLoadError(page, err);
      return;
    }
    if (page !== view) return;

    const ro = rel.rollout || {};
    const running = {};
    devices.forEach((d) => { const v = d.agent_version || '—'; running[v] = (running[v] || 0) + 1; });
    const testers = devices.filter((d) => d.test_ring);
    const globalCfg = cfg.configs.find((c) => c.scope === 'global' && c.watch_services !== null);
    const overrides = cfg.configs.filter((c) => c.scope !== 'global' && c.watch_services !== null);
    const labelRows = cfg.configs.filter((c) => c.labels);
    const scopeOrder = { global: 0, store: 1, device: 2 };
    labelRows.sort((a, b) => scopeOrder[a.scope] - scopeOrder[b.scope] || a.key.localeCompare(b.key));
    const fmtLabels = (m) => Object.keys(m).sort().map((k) => `${k}=${m[k]}`).join(', ');
    const hostOf = (id) => devices.find((d) => String(d.id) === String(id))?.hostname || `máy #${id}`;
    const ringPill = (v) => (v ? `<span class="pill pill-ok no-dot mono">${esc(v)}</span>` : '<span class="pill no-dot">Chưa phát hành</span>');

    page.innerHTML = `
      ${fleet ? fleetHTML(fleet) : ''}
      ${rel.signing ? '' : `<div class="card soon">${ICON.warn}<h2>Server chưa có khóa phát hành</h2><p>Chạy menu server mục 3 (cài lại dịch vụ) để tạo khóa; chưa có khóa thì không phát hành được bản agent.</p></div>`}
      <div class="card">
        <div class="card-head"><h2>Đang phát hành</h2><span class="sub">Máy nhóm thử theo bản "Nhóm thử" nếu có, các máy khác theo bản "Tất cả máy"</span></div>
        <dl class="kv">
          <dt>Nhóm thử (${fmtNum(testers.length)} máy)</dt><dd>${ringPill(ro.test)} ${ro.test ? `<button class="btn btn-sm" data-ring-stop="test"${adminOnly(LV.agents)}>Dừng</button>` : ''}</dd>
          <dt>Tất cả máy</dt><dd>${ringPill(ro.all)} ${ro.all ? `<button class="btn btn-sm" data-ring-stop="all"${adminOnly(LV.agents)}>Dừng</button>` : ''}</dd>
        </dl>
        <p class="hint">Dừng phát hành thì máy giữ bản đang chạy. Bản mới khởi động lỗi 3 lần liền thì agent tự quay về bản cài ban đầu.</p>
      </div>
      <div class="card">
        <div class="card-head"><h2>Bản agent trên server</h2><span class="sub">Mỗi lần cập nhật server (menu mục 4) có thêm bản agent cùng phiên bản</span></div>
        <div class="table-wrap"><table>
          <thead><tr><th>Phiên bản</th><th class="hide-sm">Kiến trúc</th><th>Đang chạy</th><th class="hide-sm">Có từ</th><th></th></tr></thead>
          <tbody>${rel.releases.map((r) => `
            <tr><td class="mono strong">${esc(r.version)}</td>
              <td class="hide-sm mono">${esc(r.arches.join(', '))}</td>
              <td>${fmtNum(running[r.version] || 0)} máy</td>
              <td class="hide-sm">${esc(fmtTime(new Date(r.created_at)))}</td>
              <td><div class="btns">
                <button class="btn btn-sm" data-rollout="test" data-version="${esc(r.version)}"${adminOnly(LV.agents)}${ro.test === r.version ? ' disabled' : ''}>Phát hành nhóm thử</button>
                <button class="btn btn-sm btn-primary" data-rollout="all" data-version="${esc(r.version)}"${adminOnly(LV.agents)}${ro.all === r.version ? ' disabled' : ''}>Phát hành tất cả</button>
              </div></td></tr>`).join('') || '<tr><td colspan="5" class="empty">Chưa có bản agent nào. Cập nhật server (menu mục 4) để có bản đầu tiên.</td></tr>'}
          </tbody></table></div>
        <p class="hint">Phiên bản đang chạy trên các máy: ${Object.entries(running).map(([v, n]) => `<span class="mono">${esc(v)}</span> × ${fmtNum(n)}`).join(', ') || '—'}</p>
      </div>
      <div class="card">
        <div class="card-head"><h2>Nhóm thử</h2><span class="sub">Đánh dấu trong chi tiết máy (trang Máy)</span></div>
        <p>${testers.map((d) => `<span class="pill no-dot mono">${esc(d.hostname)}</span>`).join(' ') || 'Chưa có máy nào trong nhóm thử.'}</p>
      </div>
      <div class="card">
        <div class="card-head"><h2>Cấu hình agent</h2><span class="sub">Máy &gt; siêu thị &gt; chung. Agent nhận trong vòng 30 phút</span></div>
        <div class="form-grid">
          <label class="field full">Dịch vụ cần báo trạng thái, dùng chung cho mọi máy
            <input id="cfg-global" placeholder="pos.service, printer.service" value="${esc((globalCfg?.watch_services || []).join(', '))}"${adminOnly(LV.agentInfo)}>
            <small>Tên dịch vụ systemd, cách nhau dấu phẩy. Để trống và lưu = không theo dõi dịch vụ nào.</small></label>
        </div>
        <div class="form-actions"><button class="btn btn-primary btn-sm" id="cfg-global-save"${adminOnly(LV.agentInfo)}>Lưu cấu hình chung</button></div>
        <h3>Ghi đè theo siêu thị / máy</h3>
        <div class="table-wrap"><table>
          <thead><tr><th>Áp cho</th><th>Dịch vụ</th><th class="hide-sm">Sửa lúc</th><th></th></tr></thead>
          <tbody>${overrides.map((c) => `
            <tr><td>${c.scope === 'store' ? `Siêu thị <span class="mono">${esc(c.key)}</span>` : `Máy <span class="mono">${esc(hostOf(c.key))}</span>`}</td>
              <td class="mono">${esc((c.watch_services || []).join(', ') || '(không theo dõi)')}</td>
              <td class="hide-sm">${esc(c.updated_at ? fmtTime(new Date(c.updated_at)) : '')}${c.updated_by ? ` · ${esc(c.updated_by)}` : ''}</td>
              <td><button class="btn btn-sm btn-danger" data-cfg-del="${esc(c.scope)}" data-key="${esc(c.key)}"${adminOnly(LV.agentInfo)}>Bỏ ghi đè</button></td></tr>`).join('') || '<tr><td colspan="4" class="empty">Chưa có ghi đè nào.</td></tr>'}
          </tbody></table></div>
        <div class="form-grid">
          <label class="field">Áp cho
            <select id="ov-scope"${adminOnly(LV.agentInfo)}><option value="store">Siêu thị (mã)</option><option value="device">Máy (hostname)</option></select></label>
          <label class="field">Mã siêu thị / hostname
            <input id="ov-key" placeholder="12345 hoặc 12345-TN1-PRI"${adminOnly(LV.agentInfo)}></label>
          <label class="field full">Dịch vụ
            <input id="ov-watch" placeholder="pos.service"${adminOnly(LV.agentInfo)}></label>
        </div>
        <div class="form-actions"><button class="btn btn-sm" id="ov-save"${adminOnly(LV.agentInfo)}>Thêm / sửa ghi đè</button></div>
      </div>
      <div class="card">
        <div class="card-head"><h2>Nhãn máy (chọn rule)</h2><span class="sub">Gộp theo từng nhãn: chung &lt; siêu thị &lt; máy. Agent nhận trong vòng 30 phút</span></div>
        <p class="hint">Agent tự biết <span class="mono">role</span> (pri / sec / phu) và <span class="mono">store</span> từ hostname, <span class="mono">os</span> (ví dụ ubuntu-22.04) từ /etc/os-release.
          Nhãn ở đây ghi đè các giá trị đó hoặc thêm nhãn tự do; rule có <span class="mono">applies_to</span> chỉ chạy trên máy có nhãn khớp.</p>
        <div class="table-wrap"><table>
          <thead><tr><th>Áp cho</th><th>Nhãn</th><th class="hide-sm">Sửa lúc</th><th></th></tr></thead>
          <tbody>${labelRows.map((c) => `
            <tr><td>${c.scope === 'global' ? 'Mọi máy' : c.scope === 'store' ? `Siêu thị <span class="mono">${esc(c.key)}</span>` : `Máy <span class="mono">${esc(hostOf(c.key))}</span>`}</td>
              <td class="mono">${esc(fmtLabels(c.labels))}</td>
              <td class="hide-sm">${esc(c.updated_at ? fmtTime(new Date(c.updated_at)) : '')}${c.updated_by ? ` · ${esc(c.updated_by)}` : ''}</td>
              <td><button class="btn btn-sm btn-danger" data-lb-del="${esc(c.scope)}" data-key="${esc(c.key)}"${adminOnly(LV.agentInfo)}>Bỏ nhãn</button></td></tr>`).join('') || '<tr><td colspan="4" class="empty">Chưa đặt nhãn nào: agent dùng role / store / os tự suy ra.</td></tr>'}
          </tbody></table></div>
        <div class="form-grid">
          <label class="field">Áp cho
            <select id="lb-scope"${adminOnly(LV.agentInfo)}><option value="global">Mọi máy</option><option value="store">Siêu thị (mã)</option><option value="device">Máy (hostname)</option></select></label>
          <label class="field">Mã siêu thị / hostname
            <input id="lb-key" placeholder="bỏ trống khi áp cho mọi máy"${adminOnly(LV.agentInfo)}></label>
          <label class="field full">Nhãn
            <input id="lb-labels" placeholder="role=pri, vung=mien-nam" autocomplete="off" spellcheck="false"${adminOnly(LV.agentInfo)}>
            <small>khoa=gia_tri, cách nhau dấu phẩy. Chữ thường, số, . _ -. Lưu sẽ thay toàn bộ nhãn ở cấp này.</small></label>
        </div>
        <div class="form-actions"><button class="btn btn-sm" id="lb-save"${adminOnly(LV.agentInfo)}>Lưu nhãn</button></div>
      </div>`;
    $$('[data-p]', page).forEach((b) => { b.style.width = `${b.dataset.p}%`; }); // CSP: không dùng style nội tuyến

    const saveCfg = async (scope, key, watch, okMsg) => {
      try {
        await postJSON('/admin/v1/agent/config', { scope, key, watch_services: watch });
        toast(okMsg);
        pageAgent();
      } catch (err) { toast(`Không lưu được: ${err.message}`); }
    };

    const saveLabels = async (scope, key, labels, okMsg) => {
      try {
        await postJSON('/admin/v1/agent/labels', { scope, key, labels });
        toast(okMsg);
        pageAgent();
      } catch (err) { toast(`Không lưu được: ${err.message}`); }
    };

    page.addEventListener('click', async (e) => {
      const ro2 = e.target.closest('[data-rollout]');
      if (ro2 && !ro2.disabled) {
        const ring = ro2.dataset.rollout, v = ro2.dataset.version;
        const ok = await confirmBox(ring === 'test' ? 'Phát hành cho nhóm thử?' : 'Phát hành cho tất cả máy?',
          `<p>Bản <strong class="mono">${esc(v)}</strong> sẽ được ${ring === 'test' ? `${fmtNum(testers.length)} máy nhóm thử` : 'mọi máy đã duyệt'} tải về ở lần heartbeat tới (tối đa khoảng 30 phút), kiểm chữ ký rồi tự khởi động lại.</p>`,
          'Phát hành', ring === 'all');
        if (!ok) return;
        try { await postJSON('/admin/v1/agent/rollout', { ring, version: v }); toast(`Đã phát hành ${v}`); pageAgent(); }
        catch (err) { toast(`Không phát hành được: ${err.message}`); }
        return;
      }
      const stop = e.target.closest('[data-ring-stop]');
      if (stop && !stop.disabled) {
        try { await postJSON('/admin/v1/agent/rollout', { ring: stop.dataset.ringStop, version: '' }); toast('Đã dừng phát hành'); pageAgent(); }
        catch (err) { toast(`Không dừng được: ${err.message}`); }
        return;
      }
      const lbDel = e.target.closest('[data-lb-del]');
      if (lbDel && !lbDel.disabled) { saveLabels(lbDel.dataset.lbDel, lbDel.dataset.key, null, 'Đã bỏ nhãn'); return; }
      if (e.target.closest('#lb-save')) {
        const scope = $('#lb-scope').value;
        let key = $('#lb-key').value.trim();
        if (scope === 'global') key = '';
        else if (scope === 'device') {
          const d = devices.find((x) => x.hostname.toLowerCase() === key.toLowerCase());
          if (!d) { toast('Không có máy đang hoạt động với hostname này'); return; }
          key = String(d.id);
        } else if (!/^[0-9]{1,10}$/.test(key)) { toast('Mã siêu thị chỉ gồm chữ số'); return; }
        const labels = {};
        for (const part of $('#lb-labels').value.split(',').map((x) => x.trim()).filter(Boolean)) {
          const i = part.indexOf('=');
          if (i < 1) { toast(`"${part}" phải có dạng khoa=gia_tri`); return; }
          labels[part.slice(0, i).trim()] = part.slice(i + 1).trim();
        }
        saveLabels(scope, key, Object.keys(labels).length ? labels : null, 'Đã lưu nhãn');
        return;
      }
      const del = e.target.closest('[data-cfg-del]');
      if (del && !del.disabled) { saveCfg(del.dataset.cfgDel, del.dataset.key, null, 'Đã bỏ ghi đè'); return; }
      if (e.target.closest('#cfg-global-save')) {
        saveCfg('global', '', splitList($('#cfg-global').value), 'Đã lưu cấu hình chung');
        return;
      }
      if (e.target.closest('#ov-save')) {
        const scope = $('#ov-scope').value;
        let key = $('#ov-key').value.trim();
        if (scope === 'device') {
          const d = devices.find((x) => x.hostname.toLowerCase() === key.toLowerCase());
          if (!d) { toast('Không có máy đang hoạt động với hostname này'); return; }
          key = String(d.id);
        } else if (!/^[0-9]{1,10}$/.test(key)) { toast('Mã siêu thị chỉ gồm chữ số'); return; }
        saveCfg(scope, key, splitList($('#ov-watch').value), 'Đã lưu ghi đè');
      }
    });
  }

  // ---------------------------------------------------------------- trang: sắp có
  // ---------------------------------------------------------------- trang: Cụm server
  // Mọi nút ở đây chỉ ghi XÁC NHẬN CỦA ADMIN TRÊN NODE NÀY. Quyết định có hiệu lực khi đủ số node
  // cũng được xác nhận (thêm node: mọi node; còn lại: quá nửa) — phải đăng nhập web từng node.
  const CLUSTER_ACT = {
    'member.add': 'thêm node',
    'member.isolate': 'cô lập',
    'member.restore': 'bỏ cô lập',
    'member.remove': 'gỡ khỏi cụm',
  };

  async function pageCluster() {
    setTitle('Cụm server');
    const page = view;
    page.innerHTML = '<p class="hint">Đang tải…</p>';
    async function load() {
      let c;
      try { c = await getJSON('/admin/v1/cluster'); } catch (err) { if (page === view) showLoadError(page, err); return; }
      if (page !== view) return;
      if (!c.enabled || !c.initialized) {
        page.innerHTML = `<div class="card soon">${ICON.clock}<h2>${c.joining ? 'Node đang xin vào cụm' : 'Server này chưa thuộc cụm nào'}</h2>
          <p>${c.joining
    ? `Đã gửi yêu cầu qua <span class="mono">${esc(c.joining.target)}</span>. Admin cần duyệt trên web của mọi node trong cụm, so với mã khóa dưới đây.`
    : 'Tạo cụm mới bằng lệnh <span class="mono">scs-server cluster init</span>, hoặc xin vào cụm đã có bằng <span class="mono">scs-server cluster join</span>.'}</p>
          ${c.enabled ? `<p>Mã node <span class="mono strong">${esc(c.node_id)}</span><br>Mã khóa <span class="mono strong">${esc(c.fingerprint)}</span></p>` : ''}</div>`;
        return;
      }
      const approved = (type, id) => Boolean((c.approvals || {})[`${type}:${id}`]);
      const actBtn = (type, m, label, cls) => (approved(type, m.id)
        ? `<button class="btn btn-sm" data-unapprove="${type}" data-id="${esc(m.id)}" data-name="${esc(m.name)}"${adminOnly(LV.cluster)}>Rút xác nhận ${esc(CLUSTER_ACT[type])}</button>`
        : `<button class="btn btn-sm ${cls || ''}" data-approve="${type}" data-id="${esc(m.id)}" data-name="${esc(m.name)}" data-fp="${esc(m.fingerprint)}"${adminOnly(LV.cluster)}>${esc(label)}</button>`);
      const waiting = Object.keys(c.approvals || {});
      const equiv = Object.entries(c.equivocators || {});
      page.innerHTML = `
        ${c.fork ? `<div class="card soon">${ICON.warn}<h2>Nhật ký cụm bị tách nhánh</h2><p>${esc(c.fork)}</p>
          <p>Server này đã dừng ra quyết định mới. Có node đã ký hai quyết định trái nhau: cô lập node đó rồi liên hệ người quản trị để chọn nhánh đúng.</p></div>` : ''}
        ${equiv.length ? `<div class="card soon">${ICON.warn}<h2>Có node ký hai đề nghị trái nhau</h2>
          <p>${equiv.map(([id, why]) => `<span class="mono strong">${esc(id)}</span>: ${esc(why)}`).join('<br>')}</p>
          <p>Đây là dấu hiệu node bị chiếm quyền hoặc lỗi nặng. Nên cô lập node đó.</p></div>` : ''}
        <div class="card">
          <div class="card-head"><h2>Cụm ${esc(c.cluster)}</h2><span class="sub">Quyết định cần ${fmtNum(c.majority)}/${fmtNum(c.valid)} node hợp lệ ký; thêm node cần ${fmtNum(c.valid)}/${fmtNum(c.valid)}</span></div>
          <dl class="kv">
            <dt>Mã cụm</dt><dd class="mono">${esc(c.cluster_id)}</dd>
            <dt>Node này</dt><dd><span class="mono strong">${esc(c.node_id)}</span></dd>
            <dt>Mã khóa node này</dt><dd class="mono">${esc(c.fingerprint)}</dd>
            <dt>Số quyết định</dt><dd>${fmtNum(c.seq)} (danh sách cụm đời ${fmtNum(c.epoch)})</dd>
          </dl>
        </div>
        <div class="card">
          <div class="card-head"><h2>Node trong cụm</h2><span class="sub">Dòng chữ nhỏ dưới tên là mã khóa của node</span></div>
          <p class="hint">"Cô lập tại đây" có hiệu lực ngay trên server này. Các nút còn lại là xác nhận của bạn trên server này: phải xác nhận trên đủ số server thì mới có hiệu lực.</p>
          <div class="table-wrap"><table>
            <thead><tr><th>Node</th><th>Trạng thái</th><th class="hide-sm">Địa chỉ cổng cụm</th><th></th></tr></thead>
            <tbody>${c.members.map((m) => `
              <tr><td><span class="strong">${esc(m.name)}</span>${m.self ? ' <span class="pill pill-info no-dot">node này</span>' : ''}<br><span class="mono nowrap hint">${esc(m.fingerprint)}</span></td>
                <td>${m.status === 'active' ? '<span class="pill pill-ok">Hoạt động</span>' : '<span class="pill pill-bad">Bị cô lập</span>'}
                  ${m.isolated_local ? '<br><span class="pill pill-warn no-dot">Cô lập tại node này</span>' : ''}</td>
                <td class="hide-sm mono">${m.addrs.cluster.map(esc).join('<br>')}</td>
                <td>${m.self ? '' : `<div class="btns btns-col">
                  <button class="btn btn-sm" data-local="${m.isolated_local ? 'off' : 'on'}" data-id="${esc(m.id)}" data-name="${esc(m.name)}"${adminOnly(LV.cluster)}>${m.isolated_local ? 'Nối lại tại đây' : 'Cô lập tại đây'}</button>
                  ${m.status === 'active' ? actBtn('member.isolate', m, 'Cô lập toàn cụm', 'btn-danger') : actBtn('member.restore', m, 'Bỏ cô lập')}
                  ${actBtn('member.remove', m, 'Gỡ khỏi cụm')}
                </div>`}</td></tr>`).join('')}
            </tbody></table></div>
          ${waiting.length ? `<p class="hint">Đã xác nhận trên node này, đang chờ các node khác: ${waiting.map((k) => {
    const i = k.lastIndexOf(':'); return `${esc(CLUSTER_ACT[k.slice(0, i)] || k)} <span class="mono">${esc(k.slice(i + 1))}</span>`;
  }).join(', ')}. Đăng nhập web của các node còn lại và xác nhận cùng việc đó.</p>` : ''}
        </div>
        <div class="card">
          <div class="card-head"><h2>Server chờ vào cụm</h2><span class="sub">Phải duyệt trên mọi node. Chỉ duyệt khi mã khóa trùng với mã in trên chính server đó</span></div>
          <div class="table-wrap"><table>
            <thead><tr><th>Tên node</th><th>Mã khóa (so với mã in trên server đó)</th><th class="hide-sm">Địa chỉ</th><th class="hide-sm">Nhận lúc</th><th></th></tr></thead>
            <tbody>${c.joins.map((j) => `
              <tr><td><span class="strong">${esc(j.member.name)}</span><br><span class="mono">${esc(j.member.id)}</span></td>
                <td class="mono strong nowrap">${esc(j.fingerprint)}</td>
                <td class="hide-sm mono">${j.member.addrs.cluster.map(esc).join('<br>')}</td>
                <td class="hide-sm">${esc(fmtTime(new Date(j.received_at)))}${j.via ? '<br>qua node khác' : ''}</td>
                <td><div class="btns">
                  ${j.approved ? '<span class="pill pill-ok no-dot">Đã duyệt trên node này</span>'
    : `<button class="btn btn-sm btn-primary" data-approve="member.add" data-id="${esc(j.member.id)}" data-name="${esc(j.member.name)}" data-fp="${esc(j.fingerprint)}"${adminOnly(LV.cluster)}>Duyệt</button>`}
                  <button class="btn btn-sm" data-reject="${esc(j.member.id)}" data-name="${esc(j.member.name)}"${adminOnly(LV.cluster)}>Từ chối</button>
                </div></td></tr>`).join('') || '<tr><td colspan="5" class="empty">Không có server nào đang xin vào cụm.</td></tr>'}
            </tbody></table></div>
        </div>
        <p class="hint">Tự cập nhật mỗi 10 giây.</p>`;
    }
    page.addEventListener('click', async (e) => {
      const b = e.target.closest('button');
      if (!b || b.disabled) return;
      const { id, name } = b.dataset;
      try {
        if (b.dataset.approve) {
          const type = b.dataset.approve;
          const isAdd = type === 'member.add';
          const ok = await confirmBox(`Xác nhận ${CLUSTER_ACT[type]} ${name}?`,
            `<p>Node <span class="mono strong">${esc(name)}</span> (${esc(id)})</p>
             ${isAdd ? `<p>Mã khóa: <span class="mono strong">${esc(b.dataset.fp)}</span></p><p><strong>Chỉ duyệt khi mã này trùng với mã in trên chính server đó.</strong> Thêm node cần mọi node trong cụm duyệt.</p>`
    : '<p>Đây là xác nhận trên node này. Cần quá nửa số node (không tính node bị nhắm tới) cùng xác nhận thì mới có hiệu lực.</p>'}`,
            isAdd ? 'Duyệt' : 'Xác nhận', !isAdd);
          if (!ok) return;
          const r = await postJSON('/admin/v1/cluster/approve', { type, id });
          toast(r.message);
        } else if (b.dataset.unapprove) {
          await postJSON('/admin/v1/cluster/unapprove', { type: b.dataset.unapprove, id });
          toast(`Đã rút xác nhận ${CLUSTER_ACT[b.dataset.unapprove]} ${name}`);
        } else if (b.dataset.reject) {
          if (!(await confirmBox(`Từ chối ${name}?`, '<p>Yêu cầu bị xóa trên node này. Server đó có thể gửi lại.</p>', 'Từ chối', true))) return;
          await postJSON('/admin/v1/cluster/reject-join', { id: b.dataset.reject });
          toast(`Đã từ chối ${name}`);
        } else if (b.dataset.local) {
          const on = b.dataset.local === 'on';
          if (on && !(await confirmBox(`Cô lập ${name} tại node này?`,
            '<p>Node này ngừng liên lạc với node đó <strong>ngay lập tức</strong>, không cần node khác đồng ý. Dùng khi nghi node đó bị tấn công. Các node khác không bị ảnh hưởng cho tới khi bạn cô lập trên chúng hoặc cô lập toàn cụm.</p>', 'Cô lập ngay', true))) return;
          await postJSON('/admin/v1/cluster/isolate-local', { id, on });
          toast(on ? `Đã cô lập ${name} tại node này` : `Đã nối lại ${name} tại node này`);
        } else {
          return;
        }
        load();
      } catch (err) {
        toast(`Không làm được: ${err.message}`);
      }
    });
    await load();
    refreshTimer = setInterval(() => { if (!$('#dialog').open) load(); }, 10000);
  }

  // Địa chỉ server gửi cho agent: thêm địa chỉ mới trước khi đổi mạng, gỡ địa chỉ cũ khi hết máy dùng.
  async function pageServers() {
    setTitle('Địa chỉ server');
    const page = view;
    page.innerHTML = '<p class="hint">Đang tải…</p>';
    let hosts = new Map();
    async function load() {
      let s;
      try {
        const [j, devs] = await Promise.all([
          getJSON('/admin/v1/agent/servers'),
          getJSON('/admin/v1/devices?status=approved&fields=brief').then((x) => x.devices).catch(() => []),
        ]);
        s = j.stats;
        hosts = new Map(devs.map((d) => [d.id, d.hostname]));
      } catch (err) { if (page === view) showLoadError(page, err); return; }
      if (page !== view) return;
      const pct = s.online ? Math.round((s.synced * 100) / s.online) : 0;
      const inList = s.addrs.filter((a) => a.in_list);
      const outside = s.addrs.filter((a) => !a.in_list);
      const row = (a, i) => `
        <tr><td><span class="mono strong">${esc(a.url)}</span>${a.note ? `<br><span class="hint">${esc(a.note)}</span>` : ''}</td>
          <td class="num">${fmtNum(a.using)}</td>
          <td class="hide-sm">${esc(a.added ? fmtTime(new Date(a.added)) : '')}</td>
          <td><div class="btns">
            <button class="btn btn-sm" data-act="up" data-url="${esc(a.url)}"${i === 0 ? ' disabled' : adminOnly(LV.servers)} aria-label="Lên">↑</button>
            <button class="btn btn-sm" data-act="down" data-url="${esc(a.url)}"${i === inList.length - 1 ? ' disabled' : adminOnly(LV.servers)} aria-label="Xuống">↓</button>
            <button class="btn btn-sm btn-danger" data-act="remove" data-url="${esc(a.url)}" data-using="${a.using}"${inList.length === 1 ? ' disabled title="Phải còn ít nhất một địa chỉ"' : adminOnly(LV.servers)}>Gỡ</button>
          </div></td></tr>`;
      page.innerHTML = `
        ${s.file_error ? `<div class="card soon">${ICON.warn}<h2>File danh sách bị lỗi</h2><p class="mono">${esc(s.file_error)}</p>
          <p>Server đang gửi danh sách cũ. Sửa bằng lệnh <span class="mono">scs-server servers set</span> trên server (menu mục 15).</p></div>` : ''}
        <div class="grid-kpi">
          <div class="card kpi"><span class="sub">Máy đang gọi về (${fmtNum(s.window_s / 60)} phút qua)</span><strong>${fmtNum(s.online)}</strong></div>
          <div class="card kpi"><span class="sub">Đã nhận danh sách hiện tại</span><strong>${fmtNum(s.synced)} <small>(${pct}%)</small></strong></div>
          <div class="card kpi"><span class="sub">Còn giữ danh sách cũ</span><strong>${fmtNum(s.previous)}</strong></div>
          <div class="card kpi"><span class="sub">Agent bản cũ (không báo)</span><strong>${fmtNum(s.unknown)}</strong></div>
        </div>
        <div class="card">
          <div class="card-head"><h2>Danh sách gửi cho agent</h2><span class="sub">${fmtNum(inList.length)}/${fmtNum(s.max)} địa chỉ · thứ tự là thứ tự agent thử</span></div>
          <div class="table-wrap"><table>
            <thead><tr><th>Địa chỉ</th><th class="num">Máy đang dùng</th><th class="hide-sm">Thêm lúc</th><th></th></tr></thead>
            <tbody>${inList.map(row).join('') || '<tr><td colspan="4" class="empty">Chưa có địa chỉ nào: agent chỉ dùng địa chỉ lúc cài.</td></tr>'}</tbody>
          </table></div>
          <div class="card-body">
            <div class="form-grid">
              <label class="field">Địa chỉ mới
                <input id="sv-url" placeholder="https://ten.ddns.net:16222" autocomplete="off" spellcheck="false"${adminOnly(LV.servers)}>
                <small>Dạng https://&lt;IP hoặc tên miền&gt;:&lt;cổng&gt;. IP WAN / tên miền dùng cổng chuyển tiếp trên router về 6222.</small></label>
              <label class="field">Ghi chú
                <input id="sv-note" maxlength="80" placeholder="Địa điểm mới - mạng VNPT"${adminOnly(LV.servers)}></label>
            </div>
            <div class="form-actions">
              <label class="check"><input type="checkbox" id="sv-first"${adminOnly(LV.servers)}> Đặt lên đầu</label>
              <button class="btn btn-primary btn-sm" id="sv-add"${adminOnly(LV.servers)}>Thêm địa chỉ</button>
            </div>
          </div>
        </div>
        ${outside.length ? `<div class="card">
          <div class="card-head"><h2>Máy còn gọi qua địa chỉ ngoài danh sách</h2><span class="sub">Địa chỉ đã gỡ hoặc địa chỉ lúc cài agent</span></div>
          <div class="table-wrap"><table><thead><tr><th>Địa chỉ</th><th class="num">Máy</th></tr></thead>
            <tbody>${outside.map((a) => `<tr><td class="mono">${esc(a.url)}</td><td class="num">${fmtNum(a.using)}</td></tr>`).join('')}</tbody></table></div>
          <div class="card-body"><p class="hint">Agent luôn giữ địa chỉ lúc cài trong danh sách của nó. Khi địa chỉ đó không còn dùng được, agent tự chuyển sang địa chỉ trong danh sách và lần khởi động sau thử địa chỉ gọi được lần cuối trước.</p></div>
        </div>` : ''}
        ${s.pending.length ? `<div class="card">
          <div class="card-head"><h2>Máy chưa nhận danh sách hiện tại</h2><span class="sub">Nhận ở lần heartbeat kế tiếp (≤ 30 phút)</span></div>
          <div class="card-body"><p>${s.pending.map((id) => `<span class="pill no-dot mono">${esc(hosts.get(id) || `#${id}`)}</span>`).join(' ')}</p></div></div>` : ''}
        <div class="card">
          <div class="card-head"><h2>Đổi địa điểm / đổi mạng không mất kết nối</h2></div>
          <div class="card-body">
            <ol class="hint">
              <li>Thêm địa chỉ mới (IP WAN mới hoặc tên miền DDNS) <strong>trước khi</strong> chuyển, lúc agent còn gọi được server.</li>
              <li>Chờ ô "Đã nhận danh sách hiện tại" gần 100% (mỗi máy nhận ở heartbeat kế tiếp, tối đa khoảng 30 phút).</li>
              <li>Chuyển server sang mạng mới. Agent thấy địa chỉ cũ không gọi được thì tự thử địa chỉ kế tiếp.</li>
              <li>Khi cột "Máy đang dùng" của địa chỉ cũ về 0, gỡ địa chỉ cũ.</li>
            </ol>
            <p class="hint">Không biết trước IP mới thì không báo trước cho agent được: nên luôn có một tên miền DDNS trong danh sách.
              Số liệu tính từ lúc server khởi động (${esc(fmtTime(new Date(s.since)))}), mỗi máy cập nhật qua heartbeat. Tự cập nhật mỗi 15 giây.</p>
          </div>
        </div>`;
    }
    async function change(body) {
      const r = await api('/admin/v1/agent/servers', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
      });
      const j = await r.json().catch(() => ({}));
      return { status: r.status, j };
    }
    page.addEventListener('click', async (e) => {
      const b = e.target.closest('button');
      if (!b || b.disabled) return;
      try {
        if (b.id === 'sv-add') {
          const url = $('#sv-url').value.trim();
          if (!url) { toast('Nhập địa chỉ trước'); return; }
          const { status, j } = await change({ action: 'add', url, note: $('#sv-note').value.trim(), first: $('#sv-first').checked });
          if (status !== 200) throw new Error(j.error || `lỗi ${status}`);
          toast(`Đã thêm ${url}. Agent nhận trong vòng 30 phút.`);
        } else if (b.dataset.act === 'remove') {
          const url = b.dataset.url;
          const using = Number(b.dataset.using || 0);
          if (!(await confirmBox(`Gỡ ${url}?`,
            `<p>Agent sẽ bỏ địa chỉ <span class="mono strong">${esc(url)}</span> ở lần heartbeat kế tiếp.</p>
             ${using ? `<p><strong>Còn ${fmtNum(using)} máy đang gọi qua địa chỉ này.</strong> Sau khi nhận danh sách mới, các máy đó chỉ còn các địa chỉ khác (và địa chỉ lúc cài).</p>` : ''}`,
            'Gỡ', true))) return;
          let { status, j } = await change({ action: 'remove', url });
          if (status === 409 && j.using) ({ status, j } = await change({ action: 'remove', url, force: true }));
          if (status !== 200) throw new Error(j.error || `lỗi ${status}`);
          toast(`Đã gỡ ${url}`);
        } else if (b.dataset.act === 'up' || b.dataset.act === 'down') {
          const { status, j } = await change({ action: b.dataset.act, url: b.dataset.url });
          if (status !== 200) throw new Error(j.error || `lỗi ${status}`);
        } else {
          return;
        }
        load();
      } catch (err) {
        toast(`Không làm được: ${err.message}`);
      }
    });
    await load();
    refreshTimer = setInterval(() => {
      const typing = document.activeElement && ['sv-url', 'sv-note'].includes(document.activeElement.id);
      if (!$('#dialog').open && !typing) load();
    }, 15000);
  }

  // ---------------------------------------------------------------- trang: Rule quét log
  // Kho bộ rule trên server: tự chia chưa ký / đã ký / cần ký lại / lỗi. Duyệt = ký bằng khóa phát
  // hành của server; server trong cụm thì phải được quá nửa server duyệt (quyết định ruleset.publish).
  const RULE_ST = {
    'chua-ky': ['pill-warn', 'Chưa ký'],
    'da-ky': ['pill-ok', 'Đã ký'],
    'can-ky-lai': ['pill-bad', 'Cần ký lại'],
    loi: ['pill-bad', 'Lỗi'],
  };
  const ruleKey = (e) => `${e.name}@${e.version}`;

  function setRuleCount(entries) {
    const n = entries.filter((e) => e.status === 'chua-ky' || e.status === 'can-ky-lai').length;
    $('#nav-rules').textContent = n || '';
  }

  async function refreshRuleCount() {
    try { setRuleCount((await getJSON('/admin/v1/rules')).entries); } catch { /* bỏ qua */ }
  }

  async function pageRules() {
    setTitle('Rule quét log');
    const page = view;
    const state = { filter: '', data: null, assign: [], devices: [] };
    page.innerHTML = '<p class="hint">Đang tải…</p>';

    const counts = (list) => {
      const c = { '': list.length };
      for (const e of list) c[e.status] = (c[e.status] || 0) + 1;
      return c;
    };

    function render() {
      const j = state.data;
      const list = j.entries;
      const c = counts(list);
      const rows = list.filter((e) => !state.filter || e.status === state.filter);
      const cl = j.cluster;
      const chip = (k, label) => `<button class="chip${state.filter === k ? ' active' : ''}" data-filter="${k}">${esc(label)} (${fmtNum(c[k] || 0)})</button>`;
      const row = (e) => {
        const signedTxt = e.signed ? `${esc(fmtTime(new Date(e.signed.at)))} · ${esc(e.signed.by)}` : '';
        let clTxt = '';
        if (cl && e.name) {
          clTxt = e.cluster ? `<span class="pill pill-ok no-dot">Cụm duyệt #${esc(e.cluster.seq)}</span>` : '<span class="pill no-dot">Cụm chưa duyệt</span>';
        }
        // "Cần ký lại" vì sửa nguồn mà giữ version thì không ký được (phải tăng version); vì đổi khóa thì ký lại được.
        const edited = /đã sửa sau khi ký/.test(e.error || '');
        const canSign = !!e.file && (e.status === 'chua-ky' || (e.status === 'can-ky-lai' && !edited));
        const signAttr = j.signing ? adminOnly(LV.rules) : ' disabled title="Server chưa có khóa phát hành"';
        const bundleURL = `/admin/v1/rules/bundle?name=${encodeURIComponent(e.name)}&version=${encodeURIComponent(e.version)}`;
        return `<tr>
          <td><span class="strong">${esc(e.name || '(không đọc được)')}</span><br><span class="mono hint">${esc(e.version || e.file)}</span></td>
          <td>${pill(RULE_ST[e.status] || ['', e.status])}${clTxt ? `<br>${clTxt}` : ''}</td>
          <td class="num hide-sm">${e.rules ? `${fmtNum(e.enabled)}/${fmtNum(e.rules)}` : ''}</td>
          <td class="num hide-sm">${e.tests ? fmtNum(e.tests) : ''}</td>
          <td class="num">${j.devices ? fmtNum(j.devices[list.indexOf(e)] || 0) : '—'}</td>
          <td class="hide-sm">${signedTxt}</td>
          <td><div class="btns">
            <button class="btn btn-sm" data-act="view" data-file="${esc(e.file)}" data-key="${esc(ruleKey(e))}">Xem</button>
            ${canSign ? `<button class="btn btn-sm btn-primary" data-act="approve" data-file="${esc(e.file)}"${signAttr}>Duyệt &amp; ký</button>` : ''}
            ${e.bundle && e.status === 'da-ky' ? `<a class="btn btn-sm" href="${esc(bundleURL)}" download>Tải bản ký</a>` : ''}
            <button class="btn btn-sm btn-danger" data-act="remove" data-file="${esc(e.file)}" data-name="${esc(e.name)}" data-version="${esc(e.version)}" data-bundle="${e.bundle ? 1 : 0}"${adminOnly(LV.rules)}>Xóa</button>
          </div></td></tr>`;
      };
      const only = j.cluster_only || [];
      page.innerHTML = `
        ${!j.signing ? '<div class="callout">Server chưa có khóa phát hành (SCS_RELEASE_KEY): xem và thêm được, chưa ký được bộ rule.</div>' : ''}
        ${cl ? `<div class="card"><div class="card-body"><p class="hint">Server này thuộc cụm <strong>${esc(cl.name)}</strong>
          (${fmtNum(cl.valid)} server hợp lệ). Duyệt một bộ rule mới sẽ gửi đề nghị cho các server khác ký;
          cần <strong>${fmtNum(cl.majority)}</strong> server đồng ý thì server này mới ký bộ rule cho agent của nó.
          Bộ cụm đã duyệt: server khác chỉ cần thêm đúng file đó rồi bấm duyệt.</p>
          ${cl.error ? `<p class="err-text">${esc(cl.error)}</p>` : ''}</div></div>` : ''}
        <div class="card">
          <div class="toolbar">
            <div class="chips">
              ${chip('', 'Tất cả')}${chip('chua-ky', 'Chưa ký')}${chip('da-ky', 'Đã ký')}${chip('can-ky-lai', 'Cần ký lại')}${chip('loi', 'Lỗi')}
            </div>
          </div>
          <div class="table-wrap"><table>
            <thead><tr><th>Bộ rule</th><th>Trạng thái</th><th class="num hide-sm">Rule bật</th><th class="num hide-sm">Test</th><th class="num">Máy đang dùng</th><th class="hide-sm">Ký lúc · bởi</th><th></th></tr></thead>
            <tbody>${rows.map(row).join('') || `<tr><td colspan="7" class="empty">${list.length ? 'Không có bộ nào ở nhóm này.' : 'Chưa có bộ rule nào. Thêm file .yaml ở dưới.'}</td></tr>`}</tbody>
          </table></div>
        </div>
        ${(j.other_usage && j.other_usage.length) || j.no_rules || j.unknown_rules ? `<div class="card">
          <div class="card-head"><h2>Máy chưa dùng bộ nào trong kho</h2><span class="sub">Theo heartbeat gần nhất của máy đã duyệt</span></div>
          ${j.other_usage && j.other_usage.length ? `<div class="table-wrap"><table><thead><tr><th>Bộ máy đang cài</th><th class="hide-sm">SHA-256</th><th class="num">Máy</th></tr></thead>
            <tbody>${j.other_usage.map((u) => `<tr><td class="mono">${esc(u.name)}@${esc(u.version)}</td><td class="mono hide-sm">${esc(String(u.sha256).slice(0, 16))}…</td><td class="num">${fmtNum(u.devices)}</td></tr>`).join('')}</tbody></table></div>` : ''}
          <div class="card-body"><p class="hint">
            ${j.other_usage && j.other_usage.length ? 'Bộ ở bảng trên không khớp bản ký nào trong kho (bản ký khác, hoặc bộ đã xóa khỏi kho). ' : ''}
            ${j.no_rules ? `${fmtNum(j.no_rules)} máy chưa cài bộ rule nào (hoặc bộ đang cài bị lỗi). ` : ''}
            ${j.unknown_rules ? `${fmtNum(j.unknown_rules)} máy chưa báo (chưa gửi heartbeat hoặc agent bản cũ, cần cập nhật agent).` : ''}</p></div>
        </div>` : ''}
        ${only.length ? `<div class="card">
          <div class="card-head"><h2>Cụm đã duyệt, server này chưa có file</h2></div>
          <div class="table-wrap"><table><thead><tr><th>Bộ rule</th><th>Quyết định</th><th class="hide-sm">SHA-256</th></tr></thead>
            <tbody>${only.map((x) => `<tr><td><span class="strong">${esc(x.name)}</span><br><span class="mono hint">${esc(x.version)}</span></td>
              <td>#${esc(x.seq)}${x.admin ? ` · ${esc(x.admin)}` : ''}</td><td class="mono hide-sm">${esc(String(x.sha256).slice(0, 16))}…</td></tr>`).join('')}</tbody></table></div>
          <div class="card-body"><p class="hint">Thêm đúng file nguồn của bộ đó (cùng nội dung) rồi bấm "Duyệt &amp; ký": ký ngay, các server không phải bỏ phiếu lại.</p></div>
        </div>` : ''}
        ${assignCard(j)}
        <div class="card">
          <div class="card-head"><h2>Thêm bộ rule</h2><span class="sub">File .yaml viết theo docs/huong-dan-viet-rule.md</span></div>
          <div class="card-body">
            <div class="form-grid">
              <label class="field">File rule
                <input type="file" id="ru-file" accept=".yaml,.yml"${adminOnly(LV.rules)}>
                <small>Server kiểm cú pháp, giới hạn và chạy tests của từng rule. Hợp lệ thì vào nhóm "Chưa ký".
                  Bộ đã ký mà muốn sửa: tăng <span class="mono">version</span> rồi thêm lại.</small></label>
            </div>
            <div class="form-actions"><button class="btn btn-primary btn-sm" id="ru-add"${adminOnly(LV.rules)}>Kiểm tra và thêm</button></div>
            <p class="hint">Rule chỉ đọc log và khớp regex, không chạy được lệnh trên máy. Agent hiện chưa tự tải bộ rule:
              tải bản ký, chép sang máy rồi chạy <span class="mono">sudo scs-agent rules -install FILE.json</span> (server tự phát bộ rule là mốc M7).
              Thư mục kho trên server: <span class="mono">${esc(j.dir)}</span>.</p>
          </div>
        </div>`;
    }

    async function load() {
      try {
        const [j, as, devs] = await Promise.all([
          getJSON('/admin/v1/rules'),
          getJSON('/admin/v1/rules/assign').then((x) => x.assignments).catch(() => []),
          getJSON('/admin/v1/devices?status=approved&fields=brief').then((x) => x.devices).catch(() => []),
        ]);
        const sig = JSON.stringify([j, as, devs.map((d) => [d.id, d.hostname])]);
        if (sig === state.sig && page.firstElementChild) return; // không đổi: không vẽ lại
        state.sig = sig;
        state.data = j;
        state.assign = as;
        state.devices = devs;
      } catch (err) {
        if (page === view) showLoadError(page, err);
        return;
      }
      if (page !== view) return;
      setRuleCount(state.data.entries);
      render();
    }

    // Gán bộ rule cho máy: cấp cụ thể hơn thắng (máy > siêu thị > tất cả máy). Agent nhận ở heartbeat kế
    // tiếp (≤ 30 phút), tự tải, kiểm chữ ký, cài rồi quét log theo bộ mới.
    function assignCard(j) {
      const signed = j.entries.filter((e) => e.status === 'da-ky' && e.bundle).map(ruleKey);
      const hostOf = (id) => (state.devices || []).find((d) => String(d.id) === String(id))?.hostname || `máy #${id}`;
      const scopeTxt = (a) => (a.scope === 'global' ? 'Tất cả máy' : a.scope === 'store' ? `Siêu thị ${esc(a.key)}` : `Máy ${esc(hostOf(a.key))}`);
      const rows = (state.assign || []).map((a) => `<tr><td>${scopeTxt(a)}</td><td class="mono">${esc(a.rule_set)}</td>
        <td class="hide-sm">${a.updated_at ? esc(fmtTime(new Date(a.updated_at))) : ''}${a.updated_by ? ` · ${esc(a.updated_by)}` : ''}</td>
        <td><button class="btn btn-sm btn-danger" data-unassign="${esc(a.scope)}" data-key="${esc(a.key)}"${adminOnly(LV.rules)}>Bỏ gán</button></td></tr>`).join('');
      return `<div class="card">
        <div class="card-head"><h2>Áp dụng bộ rule cho máy</h2><span class="sub">Máy &gt; siêu thị &gt; tất cả máy. Agent nhận trong vòng 30 phút</span></div>
        <div class="table-wrap"><table><thead><tr><th>Cấp</th><th>Bộ rule</th><th class="hide-sm">Gán lúc · bởi</th><th></th></tr></thead>
          <tbody>${rows || '<tr><td colspan="4" class="empty">Chưa gán bộ nào: agent giữ bộ đang cài (nếu có).</td></tr>'}</tbody></table></div>
        <div class="card-body">
          ${signed.length ? `<div class="form-grid">
            <label class="field">Bộ rule (đã ký)<select id="as-set"${adminOnly(LV.rules)}>${signed.map((k) => `<option value="${esc(k)}">${esc(k)}</option>`).join('')}</select></label>
            <label class="field">Áp dụng cho<select id="as-scope"${adminOnly(LV.rules)}>
              <option value="global">Tất cả máy</option><option value="store">Một siêu thị</option><option value="device">Một máy</option></select></label>
            <label class="field" id="as-store-f" hidden>Mã siêu thị<input id="as-store" inputmode="numeric" placeholder="12345"${adminOnly(LV.rules)}></label>
            <label class="field" id="as-dev-f" hidden>Máy<select id="as-dev"${adminOnly(LV.rules)}>${(state.devices || []).map((d) => `<option value="${esc(d.id)}">${esc(d.hostname)}</option>`).join('')}</select></label>
          </div>
          <div class="form-actions"><button class="btn btn-primary btn-sm" id="as-save"${adminOnly(LV.rules)}>Áp dụng</button></div>`
          : '<p class="hint">Chưa có bộ nào đã ký: thêm file rule rồi bấm "Duyệt &amp; ký" trước.</p>'}
          <p class="hint">Máy nhận bộ mới ở heartbeat kế tiếp, tự tải từ server, kiểm chữ ký bằng khóa phát hành rồi cài và quét log
            theo bộ đó; cột "Máy đang dùng" và trang Máy cập nhật sau đó. Bỏ gán thì máy giữ bộ đang cài.</p>
        </div></div>`;
    }

    async function viewEntry(file, key) {
      const e = state.data.entries.find((x) => (file ? x.file === file : ruleKey(x) === key));
      if (!e) return;
      let src = '';
      if (file) {
        try {
          const r = await api(`/admin/v1/rules/source?file=${encodeURIComponent(file)}`);
          if (r.ok) src = await r.text();
        } catch { /* bỏ qua */ }
      }
      openDrawer(e.name ? ruleKey(e) : e.file, `
        <dl class="kv">
          <dt>Trạng thái</dt><dd>${pill(RULE_ST[e.status] || ['', e.status])}</dd>
          <dt>File nguồn</dt><dd class="mono">${e.file ? esc(e.file) : 'Không còn (chỉ có bản ký)'}</dd>
          ${e.description ? `<dt>Mô tả</dt><dd>${esc(e.description)}</dd>` : ''}
          ${e.rules ? `<dt>Rule</dt><dd>${fmtNum(e.rules)} (${fmtNum(e.enabled)} đang bật), ${fmtNum(e.tests)} dòng test</dd>` : ''}
          ${e.schema ? `<dt>Schema</dt><dd>${esc(e.schema)}</dd>` : ''}
          ${e.sha256 ? `<dt>SHA-256</dt><dd class="mono">${esc(e.sha256)}</dd>` : ''}
          ${e.signed ? `<dt>Ký</dt><dd>${esc(fmtTime(new Date(e.signed.at)))} · ${esc(e.signed.by)}${e.signed.cluster_seq ? ` · cụm #${esc(e.signed.cluster_seq)}` : ''}</dd>` : ''}
          ${e.cluster ? `<dt>Cụm duyệt</dt><dd>Quyết định #${esc(e.cluster.seq)}${e.cluster.admin ? ` · ${esc(e.cluster.admin)}` : ''}</dd>` : ''}
        </dl>
        ${e.error ? `<h3>Lỗi</h3><pre class="err-text">${esc(e.error)}</pre>` : ''}
        ${src ? `<h3>Nội dung</h3><pre class="src-view">${esc(src)}</pre>` : ''}`);
    }

    page.addEventListener('change', (ev) => {
      if (ev.target.id !== 'as-scope') return;
      $('#as-store-f').hidden = ev.target.value !== 'store';
      $('#as-dev-f').hidden = ev.target.value !== 'device';
    });

    page.addEventListener('click', async (ev) => {
      const chipB = ev.target.closest('[data-filter]');
      if (chipB) {
        state.filter = chipB.dataset.filter;
        render();
        return;
      }
      const b = ev.target.closest('button');
      if (!b || b.disabled) return;
      try {
        if (b.id === 'ru-add') {
          const f = $('#ru-file').files[0];
          if (!f) { toast('Chọn file .yaml trước'); return; }
          if (f.size > 2 * 1024 * 1024) { toast('File rule tối đa 2 MB'); return; }
          const r = await api('/admin/v1/rules', { method: 'POST', headers: { 'Content-Type': 'text/plain; charset=utf-8' }, body: await f.text() });
          const j = await r.json().catch(() => ({}));
          if (!r.ok) {
            infoBox('Không thêm được bộ rule', `<pre class="err-text">${esc(j.error || `lỗi ${r.status}`)}</pre>`);
            return;
          }
          toast(`Đã thêm ${ruleKey(j.entry)}: ${(RULE_ST[j.entry.status] || ['', j.entry.status])[1]}`);
          state.filter = '';
        } else if (b.id === 'as-save') {
          const scope = $('#as-scope').value;
          const key = scope === 'store' ? $('#as-store').value.trim() : scope === 'device' ? $('#as-dev').value : '';
          if (scope === 'store' && !/^[0-9]{1,10}$/.test(key)) { toast('Nhập mã siêu thị (chỉ chữ số)'); return; }
          const set = $('#as-set').value;
          const where = scope === 'global' ? 'mọi máy' : scope === 'store' ? `siêu thị ${key}` : $('#as-dev').selectedOptions[0].textContent;
          if (!(await confirmBox(`Áp dụng ${set}?`,
            `<p>Bộ <span class="mono">${esc(set)}</span> sẽ được cài cho <strong>${esc(where)}</strong> ở heartbeat kế tiếp (≤ 30 phút),
             thay bộ đang cài trên các máy đó (cấp cụ thể hơn vẫn thắng).</p>`, 'Áp dụng'))) return;
          await postJSON('/admin/v1/rules/assign', { scope, key, rule_set: set });
          toast(`Đã gán ${set} cho ${where}`);
        } else if (b.dataset.unassign) {
          if (!(await confirmBox('Bỏ gán bộ rule ở cấp này?', '<p>Máy giữ bộ đang cài; cấp trên (nếu có gán) sẽ áp dụng.</p>', 'Bỏ gán', true))) return;
          await postJSON('/admin/v1/rules/assign', { scope: b.dataset.unassign, key: b.dataset.key, rule_set: '' });
          toast('Đã bỏ gán');
        } else if (b.dataset.act === 'view') {
          await viewEntry(b.dataset.file, b.dataset.key);
          return;
        } else if (b.dataset.act === 'approve') {
          const e = state.data.entries.find((x) => x.file === b.dataset.file);
          if (!e) return;
          const cl = state.data.cluster;
          const ok = await confirmBox(`Duyệt và ký ${ruleKey(e)}?`,
            `<p>${fmtNum(e.enabled)} rule đang bật, ${fmtNum(e.tests)} dòng test đã đạt.</p>
             <p class="mono hint break-all">SHA-256 ${esc(e.sha256)}</p>
             <p>Sau khi ký, bộ rule này được dùng cho agent. Xem lại nội dung (nút "Xem") trước khi duyệt.</p>
             ${cl && !e.cluster ? `<p><strong>Server trong cụm:</strong> gửi đề nghị cho các server khác, cần ${fmtNum(cl.majority)}/${fmtNum(cl.valid)} server ký; có thể mất vài giây.</p>` : ''}`,
            'Duyệt & ký');
          if (!ok) return;
          b.disabled = true;
          const j = await postJSON('/admin/v1/rules/approve', { file: e.file });
          toast(`Đã ký ${ruleKey(j.entry)}${j.cluster_seq ? ` (cụm duyệt #${j.cluster_seq})` : ''}`);
        } else if (b.dataset.act === 'remove') {
          const { file, name, version } = b.dataset;
          const hasBundle = b.dataset.bundle === '1';
          const label = name ? `${name}@${version}` : file;
          const ok = await confirmBox(`Xóa ${label}?`,
            `${file ? `<p>Xóa file nguồn <span class="mono">${esc(file)}</span>.</p>` : '<p>Xóa bản ký (không còn file nguồn).</p>'}
             ${file && hasBundle ? '<label class="check"><input type="checkbox" id="ru-rm-bundle"> Xóa luôn bản đã ký</label>' : ''}
             <p class="hint">Agent đã cài bộ rule này không bị ảnh hưởng.</p>`, 'Xóa', true);
          if (!ok) return;
          const box = $('#ru-rm-bundle');
          await postJSON('/admin/v1/rules/remove', file ? { file, bundle: !!(box && box.checked) } : { name, version });
          toast(`Đã xóa ${label}`);
        } else {
          return;
        }
        load();
      } catch (err) {
        toast(`Không làm được: ${err.message}`);
        load();
      }
    });
    await load();
    liveReload = load;
    refreshTimer = setInterval(() => {
      if (!$('#dialog').open && !$('#drawer').classList.contains('open')) load();
    }, 30000);
  }

  function pageSoon(title, text) {
    setTitle(title);
    view.innerHTML = `<div class="card soon">${ICON.clock}<h2>${esc(title)}</h2><p>${esc(text)}</p></div>`;
  }

  // ---------------------------------------------------------------- điều hướng
  const routes = {
    '': pageOverview,
    may: pageDevices,
    'canh-bao': () => pageAlerts(),
    'mat-lien-lac': pageOffline,
    'bao-cao-su-co': pageIncidents,
    'suc-khoe': pageHealth,
    'thiet-bi-lan': pageLAN,
    'cho-duyet': pagePending,
    'he-thong': pageSystem,
    rule: pageRules,
    'cap-nhat': pageAgent,
    cum: pageCluster,
    'dia-chi': pageServers,
    'bao-cao': pageReport,
    'tai-khoan': pageAccounts,
  };

  function route() {
    clearInterval(refreshTimer);
    liveReload = null;
    liveTopic = null;
    closeDrawer();
    $('#app').classList.remove('menu-open');
    const raw = location.hash.replace(/^#\/?/, '');
    const [path, query] = raw.split('?');
    const page = routes[path] && routeOK(path) ? path : '';
    $$('[data-route]').forEach((a) => a.classList.toggle('active', a.dataset.route === page));
    const fresh = view.cloneNode(false);
    view.replaceWith(fresh);
    view = fresh;
    routes[page](new URLSearchParams(query || ''));
    view.focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }

  // ---------------------------------------------------------------- đăng nhập
  const USER_KEY = 'scs-login-user';
  let emailOn = false; // server có gửi mail không (GET /auth/options)
  let totpOn = false; // server bật app xác thực (TOTP) không
  let loginTab = 'ssh';
  let setupToken = '';

  function loginMsg(err, ok) {
    const e = $('#login-error'), o = $('#login-ok');
    e.hidden = !err; e.textContent = err || '';
    o.hidden = !ok; o.textContent = ok || '';
  }

  function setLoginTab(tab) {
    const avail = { ssh: true, email: emailOn, register: emailOn || totpOn, totp: totpOn, setup: totpOn };
    if (!avail[tab]) tab = totpOn ? 'totp' : 'ssh';
    loginTab = tab;
    $$('[data-login-tab]').forEach((b) => b.setAttribute('aria-selected', String(b.dataset.loginTab === tab)));
    $$('[data-pane]').forEach((f) => { f.hidden = f.dataset.pane !== tab; });
    const focus = { email: '#email-user', register: '#reg-user', ssh: '#login-code', totp: '#totp-user', setup: '#setup-user' }[tab];
    $(focus).focus();
  }

  function resetEmailForms() {
    $('#email-code-f').hidden = true; $('#email-code').value = '';
    $('#email-btn').textContent = 'Gửi mã về email'; $('#email-resend').hidden = true;
    $('#email-user').readOnly = false;
    $('#reg-code-f').hidden = true; $('#reg-code').value = '';
    $('#reg-btn').textContent = emailOn ? 'Gửi mã xác minh' : 'Đăng ký';
    $('#reg-user').readOnly = false; $('#reg-email').readOnly = false;
    resetSetupForm();
  }

  function resetSetupForm() {
    setupToken = '';
    $('#setup-start').hidden = false; $('#setup-qr').hidden = true;
    $('#setup-qr-img').removeAttribute('src'); $('#setup-secret').textContent = '';
    $('#setup-code').value = ''; $('#setup-confirm').value = '';
    $('#setup-btn').textContent = 'Mở mã QR';
  }

  function showLogin(message) {
    stopLive();
    $('#app').hidden = true;
    $('#login').hidden = false;
    loginMsg(message, '');
    $('#login-code').value = '';
    const name = $('#login-name');
    if (!name.value) name.value = local.get(NAME_KEY) || '';
    for (const id of ['#email-user', '#totp-user', '#setup-user']) {
      const user = $(id);
      if (!user.value) user.value = local.get(USER_KEY) || '';
    }
    $('#totp-code').value = '';
    resetEmailForms();
    setLoginTab(loginTab);
  }

  async function loadLoginOptions() {
    try {
      const j = await (await api('/auth/options')).json();
      emailOn = !!j.email;
      totpOn = !!j.totp;
      $('#reg-domains').textContent = emailOn && j.domains && j.domains.length ? `Chỉ nhận email @${j.domains.join(', @')}.` : '';
    } catch { emailOn = false; totpOn = false; }
    $('#login-tabs').hidden = !emailOn && !totpOn;
    $$('[data-login-tab="email"]').forEach((b) => { b.hidden = !emailOn; });
    $$('[data-login-tab="totp"], [data-login-tab="setup"]').forEach((b) => { b.hidden = !totpOn; });
    // Đăng ký: có app xác thực thì email không bắt buộc (chỉ dùng khi server gửi được mail).
    $('#reg-email').hidden = !emailOn; $('#reg-email-l').hidden = !emailOn;
    $('#reg-email-l').textContent = totpOn ? 'Email (không bắt buộc: điền thì xác minh và đăng nhập được cả bằng email)' : 'Email';
    $('#reg-btn').textContent = emailOn ? 'Gửi mã xác minh' : 'Đăng ký';
    const def = totpOn ? 'totp' : 'email';
    if ((emailOn || totpOn) && (!local.get(NAME_KEY) || local.get(USER_KEY))) loginTab = def;
  }

  // POST JSON cho trang đăng nhập: trả { ok, j } với câu báo lỗi của server.
  async function loginPost(path, body) {
    const r = await api(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    let j = {};
    try { j = await r.json(); } catch { /* bỏ qua */ }
    const cap = (t) => t.charAt(0).toUpperCase() + t.slice(1) + (/[.!?)]$/.test(t) ? '' : '.');
    return { ok: r.ok, j, err: r.ok ? '' : cap(j.error || `Server lỗi (${r.status})`) };
  }

  $$('[data-login-tab]').forEach((b) => b.addEventListener('click', () => { loginMsg('', ''); setLoginTab(b.dataset.loginTab); }));

  $('#email-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = $('#email-btn');
    const username = $('#email-user').value.trim().toLowerCase();
    if (!username) return;
    btn.disabled = true;
    try {
      if ($('#email-code-f').hidden) {
        const r = await loginPost('/auth/email/code', { username });
        if (!r.ok) { loginMsg(r.err, ''); return; }
        local.set(USER_KEY, username);
        loginMsg('', r.j.message);
        $('#email-user').readOnly = true;
        $('#email-code-f').hidden = false; $('#email-resend').hidden = false;
        btn.textContent = 'Đăng nhập';
        $('#email-code').focus();
        return;
      }
      const code = $('#email-code').value.replace(/\D/g, '');
      if (code.length !== 6) { loginMsg('Mã gồm 6 chữ số.', ''); return; }
      const r = await loginPost('/auth/email/login', { username, code });
      if (!r.ok) { resetEmailForms(); loginMsg(r.err, ''); return; }
      showApp();
    } catch {
      loginMsg('Không kết nối được server.', '');
    } finally {
      btn.disabled = false;
    }
  });
  $('#email-resend').addEventListener('click', () => { resetEmailForms(); loginMsg('', ''); $('#email-btn').click(); });

  // Ô tên đăng ký: bỏ ngay ký tự không phải chữ số (dán vào cũng vậy).
  $('#reg-user').addEventListener('input', (e) => {
    const v = e.target.value.replace(/[^0-9]/g, '');
    if (v !== e.target.value) e.target.value = v;
  });

  $('#reg-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = $('#reg-btn');
    const username = $('#reg-user').value.trim();
    const email = emailOn ? $('#reg-email').value.trim().toLowerCase() : '';
    if (!username) return;
    if (!/^[0-9]{3,32}$/.test(username)) { loginMsg('Tên đăng nhập chỉ gồm chữ số 0–9, từ 3 tới 32 số.', ''); return; }
    if (!email && !totpOn) { loginMsg('Nhập email.', ''); return; }
    btn.disabled = true;
    try {
      if (!email) {
        const r = await loginPost('/auth/totp/register', { username });
        if (!r.ok) { loginMsg(r.err, ''); return; }
        local.set(USER_KEY, username);
        for (const id of ['#totp-user', '#setup-user', '#email-user']) $(id).value = username;
        $('#reg-form').reset();
        loginMsg('', r.j.message);
        return;
      }
      if ($('#reg-code-f').hidden) {
        const r = await loginPost('/auth/register', { username, email });
        if (!r.ok) { loginMsg(r.err, ''); return; }
        loginMsg('', r.j.message);
        $('#reg-user').readOnly = true; $('#reg-email').readOnly = true;
        $('#reg-code-f').hidden = false;
        btn.textContent = 'Xác minh';
        $('#reg-code').focus();
        return;
      }
      const code = $('#reg-code').value.replace(/\D/g, '');
      if (code.length !== 6) { loginMsg('Mã gồm 6 chữ số.', ''); return; }
      const r = await loginPost('/auth/register/verify', { username, code });
      resetEmailForms();
      if (!r.ok) { loginMsg(r.err, ''); return; }
      local.set(USER_KEY, username);
      $('#email-user').value = username;
      $('#reg-form').reset();
      loginMsg('', r.j.message);
    } catch {
      loginMsg('Không kết nối được server.', '');
    } finally {
      btn.disabled = false;
    }
  });

  $('#totp-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = $('#totp-btn');
    const username = $('#totp-user').value.trim().toLowerCase();
    const code = $('#totp-code').value.replace(/\D/g, '');
    if (!username) return;
    if (code.length !== 6) { loginMsg('Mã gồm 6 chữ số.', ''); return; }
    btn.disabled = true;
    try {
      const r = await loginPost('/auth/totp/login', { username, code });
      $('#totp-code').value = '';
      if (!r.ok) { loginMsg(r.err, ''); $('#totp-code').focus(); return; }
      local.set(USER_KEY, username);
      showApp();
    } catch {
      loginMsg('Không kết nối được server.', '');
    } finally {
      btn.disabled = false;
    }
  });

  $('#setup-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = $('#setup-btn');
    btn.disabled = true;
    try {
      if (!setupToken) {
        const username = $('#setup-user').value.trim().toLowerCase();
        const code = $('#setup-code').value.replace(/\D/g, '');
        if (!username) { loginMsg('Nhập tên đăng nhập.', ''); return; }
        if (code.length !== 8) { loginMsg('Mã cài đặt gồm 8 chữ số.', ''); return; }
        const r = await loginPost('/auth/totp/setup', { username, code });
        $('#setup-code').value = '';
        if (!r.ok) { loginMsg(r.err, ''); return; }
        setupToken = r.j.token;
        local.set(USER_KEY, username);
        $('#setup-qr-img').src = r.j.qr;
        $('#setup-secret').textContent = r.j.secret;
        $('#setup-acct').textContent = r.j.account;
        $('#setup-start').hidden = true; $('#setup-qr').hidden = false;
        btn.textContent = 'Xác nhận và đăng nhập';
        loginMsg('', '');
        $('#setup-confirm').focus();
        return;
      }
      const code = $('#setup-confirm').value.replace(/\D/g, '');
      if (code.length !== 6) { loginMsg('Mã gồm 6 chữ số.', ''); return; }
      const r = await loginPost('/auth/totp/confirm', { token: setupToken, code });
      $('#setup-confirm').value = '';
      if (!r.ok) {
        loginMsg(r.err, '');
        if (!(r.j.left > 0)) resetSetupForm();
        return;
      }
      resetSetupForm();
      showApp();
    } catch {
      loginMsg('Không kết nối được server.', '');
    } finally {
      btn.disabled = false;
    }
  });

  // Hỏi server phiên hiện tại; null nếu chưa đăng nhập hoặc phiên đã hết.
  async function fetchMe() {
    try {
      const r = await api('/auth/me');
      return r.ok ? await r.json() : null;
    } catch {
      return null;
    }
  }

  // applyNavLevel: ẩn mục menu ngoài quyền (mức 7), ẩn cả tiêu đề nhóm không còn mục nào. Tài khoản tự ẩn / hiện riêng.
  function applyNavLevel() {
    let group = null, any = false;
    const close = () => { if (group) group.hidden = !any; };
    for (const el of $('.nav').children) {
      if (el.classList.contains('nav-group')) { close(); group = el; any = false; continue; }
      if (el.dataset.route === undefined) continue;
      el.hidden = !routeOK(el.dataset.route);
      if (!el.hidden) any = true;
    }
    close();
    $$('.sidebar-foot [data-route]').forEach((a) => { if (a.id !== 'nav-accounts') a.hidden = !routeOK(a.dataset.route); });
  }

  async function showApp() {
    me = await fetchMe();
    if (!me) { showLogin('Phiên đăng nhập đã hết, hãy đăng nhập lại.'); return; }
    $('#login').hidden = true;
    $('#app').hidden = false;
    $('#me-name').textContent = me.name;
    $('#me-name').title = me.name;
    const roleName = me.level_name || LEVEL_NAMES[myLevel()];
    $('#me-role').textContent = roleName;
    $('#me-role').title = `${roleName} · mức quyền ${myLevel()}${me.account ? ' · tài khoản email' : ' · mã SSH'}`;
    $('#me-role').className = `pill no-dot ${isAdmin() ? 'pill-ok' : myLevel() === LV.view ? 'pill-info' : 'pill-warn'}`;
    applyNavLevel();
    refreshAccountCount();
    refreshPendingCount();
    refreshAlertCount();
    refreshRuleCount();
    loadStoreCache();
    setNotifyButton();
    startLive();
    try {
      const h = await (await api('/healthz')).json();
      $('#server-version').textContent = `SCS-Server ${h.version}`;
    } catch { /* bỏ qua */ }
    refreshUpdate(true);
    if (!updateTimer) updateTimer = setInterval(() => refreshUpdate(true), 30 * 60e3); // timer server kiểm 6 giờ / lần
    try { setHealthDot((await api('/readyz')).status === 200); } catch { setHealthDot(false); }
    route();
  }

  // Gửi mã đăng nhập; trả '' nếu thành công, ngược lại là câu báo lỗi để hiện ra.
  async function submitCode(code, name) {
    const r = await api('/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code, name }),
    });
    if (r.ok) return '';
    let msg = `Server lỗi (${r.status}).`;
    try {
      const j = await r.json();
      if (j.error) msg = j.error.charAt(0).toUpperCase() + j.error.slice(1) + '.';
      if (r.status === 401 && typeof j.left === 'number') msg += ` Còn ${j.left} lần thử.`;
    } catch { /* body không phải JSON */ }
    return msg;
  }

  $('#login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = e.submitter || $('#login-form button');
    const code = $('#login-code').value.replace(/\D/g, '');
    const name = $('#login-name').value.trim();
    if (!code || !name) return;
    btn.disabled = true;
    try {
      const problem = await submitCode(code, name);
      if (problem) { showLogin(problem); return; }
      local.set(NAME_KEY, name);
      showApp();
    } catch {
      showLogin('Không kết nối được server.');
    } finally {
      btn.disabled = false;
    }
  });

  // ---------------------------------------------------------------- nút chung
  document.addEventListener('click', (e) => {
    const a = e.target.closest('[data-action]'); if (!a) return;
    switch (a.dataset.action) {
      case 'menu': $('#app').classList.toggle('menu-open'); break;
      case 'close-drawer': closeDrawer(); break;
      case 'notify': toggleNotify(); break;
      case 'logout':
        stopLive();
        api('/auth/logout', { method: 'POST' }).catch(() => {}).finally(() => { me = null; showLogin(''); });
        break;
      case 'theme': {
        const dark = document.documentElement.dataset.theme
          ? document.documentElement.dataset.theme === 'dark'
          : matchMedia('(prefers-color-scheme: dark)').matches;
        document.documentElement.dataset.theme = dark ? 'light' : 'dark';
        local.set(THEME_KEY, document.documentElement.dataset.theme);
        break;
      }
    }
  });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeDrawer(); });
  window.addEventListener('hashchange', () => { if (!$('#app').hidden) route(); });

  // ---------------------------------------------------------------- khởi động
  const savedTheme = local.get(THEME_KEY);
  if (savedTheme === 'light' || savedTheme === 'dark') document.documentElement.dataset.theme = savedTheme;

  loadLoginOptions().then(fetchMe).then((m) => { if (m) showApp(); else showLogin(''); });
})();
