# SCS-Agent

Agent chạy trên từng máy siêu thị (một "chân" của **SCS — Spider Control Scanning**): quét log, gửi trạng thái máy và
sự kiện log về server.

- Nền tảng: Ubuntu (systemd), Go, một binary tĩnh (không cgo)
- Kế hoạch: [../docs/ke-hoach-giai-doan-1.html](../docs/ke-hoach-giai-doan-1.html)
- Dùng chung giao thức, fingerprint, quy ước hostname với server qua `../common/`

## Nguyên tắc

- Agent chỉ **chủ động gọi lên** server. Server không gửi lệnh xuống; rule và bản cập nhật agent tự kéo về, kiểm chữ ký.
- Không có bootstrap token: máy mới gửi đăng ký rồi **chờ admin duyệt** trên web.
- Gọi server qua **IP WAN của server**, cổng được chuyển tiếp (port forward) về 6222 của SCS-Server.
- Chạy bằng **user riêng** `scs-agent`, không chạy root.

## Hostname

Phải đúng quy ước, server đọc mã siêu thị và vị trí máy từ đây:

| Máy | Hostname |
|---|---|
| Máy 1 (chính) | `12345-TN1-PRI` |
| Máy 2 (chính thứ hai) | `12345-TN2-SEC` |
| Máy 3 trở đi | `12345-TN3`, `12345-TN4`… |

Sai quy ước thì agent vẫn chạy, server gắn cảnh báo, admin xem rồi quyết khi duyệt.

## Cài đặt

```bash
sudo bash scripts/install.sh --check --server https://<IP WAN>:<cổng> --ca agent-ca.pem   # chỉ kiểm tra
sudo bash scripts/install.sh --server https://<IP WAN>:<cổng> --ca agent-ca.pem [--watch pos.service]
```

Xem [../INSTALL.md](../INSTALL.md) mục 2. Dịch vụ: `deploy/systemd/scs-agent.service`.

Bản cài lần đầu ("bản khung", `/opt/scs-agent/scs-agent`, root sở hữu) kiểm chữ ký rồi chuyển sang bản server phát hành.
Bản khung cũng được thay từ server: `deploy/systemd/scs-agent-promote.timer` chạy `scs-agent promote` bằng root mỗi 30
phút; bản mới đã chạy tốt 1 giờ và qua kiểm chữ ký thì được chép vào `/opt`, giữ bản cũ để tự quay về nếu bản khung mới
không gọi được server trong 90 phút (`internal/update/promote.go`; đủ dài cho heartbeat đầu bị dời 5–30 phút sau khi máy bật).

## Lệnh

```bash
scs-agent fingerprint   # kiểm hostname, xem thành phần nhận dạng máy và mã khóa (đối chiếu khi duyệt)
scs-agent status        # cấu hình, trạng thái đăng ký, trạng thái máy sẽ gửi trong heartbeat
scs-agent run           # dịch vụ systemd gọi lệnh này
scs-agent version
sudo -u scs-agent scs-agent renew   # xin server cấp lại chứng chỉ máy ngay (khi bị báo sắp / đã hết hạn)
sudo scs-agent smart -out /tmp/smart.json   # đọc SMART tay (tác vụ scs-agent-smart.timer tự chạy mỗi ngày)
```

## SMART ổ cứng

Đọc SMART phải gửi lệnh thẳng tới ổ (SATA: ioctl SG_IO cần `CAP_SYS_RAWIO`; NVMe: lệnh admin cần `CAP_SYS_ADMIN`), nên
**không** chạy trong tiến trình agent (user thường). Bộ cài thêm tác vụ riêng `scs-agent-smart.service` + `.timer`:
chạy `scs-agent smart` mỗi ngày (và 20 phút sau khi bật máy) bằng root nhưng chỉ giữ hai quyền đó, chỉ mở thiết bị ổ
(`sd*`, `nvme`) ở chế độ **chỉ đọc**, không có mạng, chỉ ghi được `/var/lib/scs-agent-smart/` (root:scs-agent 750 — agent
đọc được, không ghi / thay được). Agent đọc `smart.json` và gửi kèm trạng thái máy. Không cần cài `smartmontools`.
File kết quả là `root:root 0644` (tác vụ không có `CAP_CHOWN` để đổi nhóm); thư mục 750 vẫn chặn mọi user ngoài nhóm
scs-agent. Bản agent trước 30/11/2026 thoát với lỗi `lchown … operation not permitted` ở bước này nên không bao giờ có
`smart.json` (máy báo "chưa có kết quả SMART"); lên bản mới là tự hết, không phải cài lại. Bản trước a7cf3fa
(02/12/2026) còn lỗi thứ hai: lệnh `smart` đọc `/etc/scs-agent/agent.env` trước khi đọc ổ, mà tác vụ không có
`CAP_DAC_OVERRIDE` / `CAP_DAC_READ_SEARCH` nên bị từ chối (`permission denied`) và thoát mỗi sáng — SMART chỉ có khi chạy
tay bằng root. Lệnh `smart` giờ không đọc cấu hình; cũng tự hết khi lên bản agent mới.

- **NVMe**: log SMART chuẩn — cờ cảnh báo nghiêm trọng, % tuổi thọ đã dùng, dự phòng còn lại, lỗi media, nhiệt độ, giờ
  chạy, số lần tắt đột ngột.
- **SATA**: bảng thuộc tính — 5 sector đã thay, 197 chờ thay, 198 không đọc được, 187, 199 lỗi CRC (cáp / cổng), 9 giờ
  chạy, 194 nhiệt độ; độ mòn SSD theo thuộc tính hãng (231 / 233 / 177 / 169 / 202, chỉ là ước tính, có hãng không có);
  "ổ tự đánh giá" = không thuộc tính pre-fail nào chạm ngưỡng.
- **Không đọc được** (ghi lý do, không lỗi): ổ ảo của card RAID phần cứng (LSI / MegaRAID / PERC / HP Smart Array…: Linux
  chỉ thấy ổ ảo; xem bằng công cụ của hãng card), phần lớn ổ USB, ổ SAS / SCSI. RAID phần mềm (`mdadm`) vẫn đọc được từng ổ.
- **Máy đang chạy**: tác vụ root thay bản khung bị sandbox, không cài thêm dịch vụ được, nên mỗi máy chạy bộ cài **một lần**:
  `sudo bash scripts/install.sh --smart-only` (menu agent mục 9) — không đụng cấu hình, khóa máy, đăng ký; bản khung cũ
  chưa có lệnh `smart` thì được thay bằng binary trong gói. Chưa cài thì web hiện "chưa có kết quả SMART".

Serial phần cứng chỉ root đọc được: chạy `sudo scs-agent fingerprint` để xem đủ.

## Cấu hình: `/etc/scs-agent/agent.env`

```bash
SCS_SERVER=https://203.0.113.10:16222          # IP WAN của server : cổng chuyển tiếp
SCS_WATCH_SERVICES=pos.service             # dịch vụ cần báo trạng thái (tùy chọn)
# SCS_SERVER_CA=/etc/scs-agent/server-ca.pem   # CA của server, đóng sẵn trong gói
# SCS_KEY_DIR=/etc/scs-agent                   # khóa riêng + chứng chỉ (quyền 600)
# SCS_STATE_DIR=/var/lib/scs-agent             # trạng thái, vị trí đọc log, hàng đợi
# SCS_LOG_LEVEL=info
SCS_PROBES=on                                # off = tắt hẳn kiểm thiết bị trong LAN (rule probe và sơ đồ LAN) trên máy này
```

`agent.env` thuộc root (640, nhóm scs-agent): agent và server không đổi được. Cài lại agent giữ nguyên `SCS_PROBES=off`.

Agent **kiểm chủ sở hữu** trước khi dùng `agent.env`, `server-ca.pem` và `release.pub` (mọi file tin cậy nằm trong
`/etc/` hoặc `/opt/`): phải là file thường, không phải symlink, thuộc root, nhóm / người khác không ghi được; sai thì
agent không chạy và ghi rõ lý do. Lý do: thư mục `/etc/scs-agent` thuộc user scs-agent (để ghi khóa, chứng chỉ máy),
nên ai chiếm được user này có thể xóa rồi đặt lại các file đó — nhưng file đặt lại luôn thuộc scs-agent, không thuộc
root, nên bị từ chối (hardlink tới file của root đã bị Ubuntu chặn sẵn, `fs.protected_hardlinks=1`). Sửa tay các file này
thì dùng `sudo` (giữ chủ root), đừng chép đè bằng user khác.

User scs-agent có mật khẩu khóa và shell `nologin`, nhưng home của nó là thư mục trạng thái `/var/lib/scs-agent` (agent
ghi được). Nếu ai đó đặt `.ssh/authorized_keys` vào đó thì sshd vẫn cho đăng nhập bằng khóa — `nologin` chặn chạy lệnh
nhưng **không chặn mở đường hầm** (`ssh -N -L`). Agent kiểm mỗi 30 giây: thấy `.ssh`, `.rhosts`, `.shosts` trong thư mục
trạng thái thì **xóa ngay** và gửi sự kiện **critical** `SCS-AGENT-SSHKEY-01` (gộp tối đa một sự kiện / 10 phút). Chặn tận
gốc (cần root, làm khi cài lại): `DenyUsers scs-agent` trong cấu hình sshd.

Agent có `CAP_DAC_READ_SEARCH` (để đọc serial phần cứng), tức mở được cả file mà user scs-agent không có quyền đọc. Để
quyền này không bị mượn qua rule đọc log, agent **chỉ đọc file log nó đọc được bằng quyền thường** (chủ file / nhóm
`adm` / quyền đọc chung), kiểm trên chính file đã mở. Ví dụ: user của ứng dụng đổi `/var/log/<app>/app.log` thành
symlink tới `/etc/shadow` → agent bỏ qua file và ghi cảnh báo, không gửi dòng nào lên server. Các log thường dùng
(`auth.log`, `syslog` thuộc nhóm `adm`; `dpkg.log` đọc chung) không bị ảnh hưởng.

### Kiểm file hệ thống và chống xóa dấu vết log (thay auditd khi máy chưa cài)

Không cần root trên từng máy, không cần bộ rule: agent tự làm, gửi sự kiện như rule thường.

- **`SCS-AGENT-FILECHG-01` — file hệ thống bị đổi.** Mỗi 30 giây agent `lstat` một danh sách cố định
  (`internal/watch/fileguard.go`) và so với lần trước: thêm, xóa, đổi nội dung (kích thước / mtime), quyền, chủ, inode,
  đích symlink, hoặc **chỉ ctime đổi** (thường là sửa rồi đặt mtime về như cũ). **Không đọc nội dung file**; liệt kê
  thư mục chỉ root đọc được (sudoers.d, crontabs) là nhờ `CAP_DAC_READ_SEARCH`, chỉ lấy tên và thông tin file.

  | Nhóm | File | Mức |
  |---|---|---|
  | Nghiêm (tool công ty ít đụng) | sudoers(.d), sshd_config(.d), passwd / shadow / group / gshadow, pam.d, pam_env.conf, ld.so.conf.d, rc.local, docker/daemon.json | **high**; **low** khi dpkg / apt / unattended-upgrades vừa chạy trong 15 phút |
  | Hay tự ghi (hệ thống, tool công ty) | crontab, cron.d, cron.hourly / daily / weekly / monthly, crontab của user, `/etc/systemd/system` và `/etc/systemd/user` (2 cấp, gồm `*.wants`, drop-in `*.d`), profile(.d), environment, bash.bashrc, xdg/autostart, sources.list(.d), trusted.gpg.d, hosts, NetworkManager.conf, NetworkManager/conf.d | **low** (chỉ ghi dòng thời gian); **high** khi thêm quyền ghi cho nhóm / người khác, chủ không còn là root (trừ crontab của user), đổi giữa symlink và file |
  | Unit của snapd trong `/etc/systemd/system` | `snap-*.mount`, `snap.*.service` / `.timer` / `.socket` (kể cả symlink trong `*.wants`) | **low** khi snapd vừa làm việc trong 15 phút (`/var/lib/snapd/state.json` / `snaps` vừa đổi: refresh tự động), không thì **high** (snap service lạ) |
  | Rootkit | `ld.so.preload` xuất hiện / đổi | **critical** |

  **Mức trần hiện tại: medium** (`fileGuardMaxSev`, người dùng chốt 30/11/2026 khi đang chỉnh báo nhầm): mọi sự kiện
  high / critical gửi lên là **medium** — chỉ ghi dòng thời gian của máy, **không mở cảnh báo**; dòng mô tả vẫn ghi mức
  gốc từng mục (`[high]`, `[critical]`) để lọc / nâng lại sau. Mức chưa cấu hình được từ server: đổi trần cần bản agent mới.

  Không theo dõi `/etc/resolv.conf` (NetworkManager ghi lại mỗi lần mạng đổi, kể cả khi nội dung giữ nguyên — máy thật
  đã báo nhầm hằng ngày) và `NetworkManager/system-connections/` (ghi khi đổi Wi-Fi). Gộp tối đa một sự kiện / 5 phút,
  mục mức cao lên đầu dòng mô tả. Mốc lưu ở `scan/files.json` (lần đầu chỉ ghi mốc, không báo); bản agent đổi danh
  sách thì mục bỏ đi được quên, mục mới thêm được ghi mốc lặng lẽ (không báo hàng loạt khi cập nhật agent).
- **`SCS-AGENT-LOGTAMPER-01` — file log đang theo dõi bị cắt ngắn, bị thay (inode mới), hoặc biến mất quá 5 phút** mà
  không thấy dấu vết logrotate (file xoay `.1`, `.1.gz`, `-YYYYMMDD` là chính file cũ hoặc vừa tạo / đổi tên trong 15
  phút). Mức **high**, tối đa một sự kiện / file / 10 phút. Đã thử với logrotate thật (create, copytruncate, có / không
  nén): không báo nhầm.
- **`SCS-AGENT-UNCLEAN-01` / `SCS-AGENT-POWERKEY-01` — máy tắt bất thường (bản 02/12/2026), mức high.** Lúc mất điện /
  treo agent không gửi được gì, nên báo **sau khi máy bật lại**: so `boot_id` với lần agent chạy trước, đọc nhật ký lần
  khởi động trước (`journalctl -b -1`, agent thuộc nhóm `systemd-journal`). Không có dấu tắt đúng quy trình ("Journal
  stopped", "Reached target … Reboot / Power-Off / Shutdown", "System is powering down / rebooting") → `UNCLEAN-01` (mất
  điện, rút nguồn, giữ nút nguồn, treo, kernel panic, reboot ép `-f`). Có qua quy trình nhưng do bấm nút nguồn (logind
  "Power key pressed"), Ctrl+Alt+Del hoặc quá nhiệt → `POWERKEY-01`. Lệnh shutdown / reboot và lịch reboot hằng ngày:
  không báo. Dòng mô tả kèm: lần cuối agent còn chạy, lúc máy bật lại, thời gian bị tắt, lần chạy trước kéo dài bao
  lâu, số lần trong 30 ngày, dấu hiệu trong nhật ký (kernel panic, soft / hard lockup, OOM, lỗi I/O, phân vùng chỉ đọc,
  lỗi phần cứng, sụt áp), dòng nhật ký cuối, bộ đếm "tắt đột ngột" SMART NVMe. Không đọc được nhật ký lần trước (journal
  không lưu trên đĩa) thì dựa vào dấu "agent dừng đúng cách" trong `scan/boot.json` (agent dừng tay rồi mất điện thì lọt).
  Chưa thử trên máy thật: nếu lịch reboot của điểm bán dùng reboot ép (`reboot -f`) thì mọi máy sẽ bị báo mỗi sáng —
  phát hành cho nhóm thử trước.

Giới hạn: biết file đổi chứ không biết **ai** đổi (cần auditd); sửa rồi trả nguyên trạng giữa hai lần kiểm thì lọt;
`/home` và `/root` bị sandbox chặn nên không kiểm được `.ssh` của người dùng / root; chỉ kiểm log mà bộ rule đang đọc,
và lúc agent tắt thì không thấy; root giả được logrotate (đổi tên rồi tạo file mới) hoặc dừng agent (lộ ra thành mất
liên lạc).

## Đăng ký

Lần chạy đầu agent sinh khóa Ed25519 (`/etc/scs-agent/key.pem`, quyền 600), gửi gói đăng ký ký bằng khóa đó,
rồi chờ duyệt — admin duyệt tay hoặc server duyệt tự động khi máy đủ điều kiện (hỏi lại mỗi 5 phút ±20%, không giới
hạn thời gian chờ; lỗi mạng giãn 30 giây → 30 phút). Được duyệt thì kiểm chứng chỉ (do CA server ký, mang đúng khóa
máy, đúng mã máy) rồi mới lưu `cert.pem`. Bị từ chối thì dừng gửi. Lỗi mạng / server bận thì giãn từ 30 giây
tới 30 phút. Đồng hồ máy lệch thì agent tự bù theo giờ server (header Date).

**Sau khi máy khởi động** (máy tại điểm bán reboot cùng giờ mỗi sáng), máy đã được duyệt từ trước dời heartbeat đầu
tiên **ngẫu nhiên 5–30 phút** (theo giây) để hàng nghìn máy không gọi về — và tải bản agent / bộ rule — cùng một phút.
Chỉ áp khi máy vừa bật (uptime dưới 20 phút): agent khởi động lại giữa chừng (sau khi tự cập nhật, restart dịch vụ)
và lần chạy đầu / đang đăng ký vẫn gọi ngay. Khoảng chờ được cắt để từ heartbeat thành công cuối (trước khi tắt) tới
heartbeat đầu sau khi bật không quá 45 phút (server báo mất liên lạc sau 60 phút), nhưng không dưới 5 phút. Trong lúc
chờ, quét log vẫn chạy và sự kiện vẫn gửi bình thường (`internal/heartbeat/boot.go`).

**Gia hạn chứng chỉ** (hạn 90 ngày): còn dưới 30 ngày thì agent gửi lại gói đăng ký bằng chính khóa máy, nhận chứng
chỉ mới (kiểm như lúc đăng ký, phải đúng mã máy) rồi dùng ngay; chưa được (server hết lượt, lỗi) thì 1 giờ sau thử
lại. Chứng chỉ đã hết hạn thì agent không gửi nó lúc bắt tay TLS (vẫn kết nối được) và thử gia hạn mỗi lần gọi.

Agent chỉ tin CA trong `server-ca.pem`: server khác (kể cả chứng chỉ hợp lệ nơi khác) không nói chuyện được.

## Heartbeat gửi gì

Uptime, phiên bản rule, số sự kiện đang chờ gửi, và trạng thái máy: hostname, bản Ubuntu, kernel,
số CPU, tải 1/5/15 phút, RAM và swap, dung lượng từng phân vùng, RAID phần mềm (`/proc/mdstat`:
hỏng ổ, đang đồng bộ lại), đồng bộ giờ NTP, trạng thái các dịch vụ theo dõi. Thêm (mốc A2): máy đã chạy bao lâu,
nhiệt độ cao nhất các cảm biến (`/sys/class/thermal`), inode và cờ **chỉ đọc** của từng phân vùng, **ổ vật lý**
(`/sys/block`: model, dung lượng, HDD/SSD, số lỗi I/O kernel đếm từ lần khởi động — `device/ioerr_cnt`, chỉ ổ
SATA/SAS có). Tất cả đọc bằng user thường, không cần quyền thêm; chưa đọc SMART (cần quyền raw với ổ). Phần nào
không đọc được thì để trống kèm lý do, không làm hỏng cả heartbeat. Xem trước: `scs-agent status`.

**Kiểm kê thiết bị LAN** (`internal/lan`, bộ rule schema 4 có sơ đồ `lan:`): sau heartbeat thành công đầu tiên rồi mỗi
`every_hb` (mặc định 7) lần, agent kiểm lần lượt từng thiết bị trong sơ đồ (ping không đặc quyền hoặc mở cổng TCP, thử
lại khi không đáp) — **chỉ thiết bị cùng dải mạng với card mạng của máy**, chính máy tính là có mặt. Kết quả (bitmap
có mặt / không kiểm, trạng thái, IP LAN của máy) gửi kèm heartbeat kế tiếp, gửi lại tới khi server nhận. `SCS_PROBES=off`
thì chỉ báo `probes_off`, không gửi gói nào. Máy không cho ping thì báo `icmp_denied`.

## Không làm phình ổ đĩa

Agent không tự ghi file log; log đi vào journald (journald tự xoay vòng theo dung lượng). Mọi thứ agent ghi đều có giới hạn:

| Ghi gì | Giới hạn |
|---|---|
| Log (journald) | Ngày thường vài KB (heartbeat thành công không ghi log). Tối đa 100 dòng dồn dập rồi 1 dòng / 10 giây — dưới ~8.700 dòng / ngày dù lỗi liên tục; dòng bị bỏ được đếm (`log_bo_qua`). Lỗi đọc file log, `journalctl` chết liên tục: báo tối đa mỗi 10 phút |
| Hàng đợi sự kiện `scan/queue.jsonl` | Tối đa 5.000 sự kiện (đầy thì bỏ sự kiện thường cũ nhất); gửi xong thì xóa khỏi file |
| Vị trí đọc log, con trỏ journald, trạng thái máy, bộ rule | Ghi đè một file, vài trăm byte – 1 MB |
| Bản agent tải về | Chỉ giữ bản vừa tải (bản cũ tự xóa) |
| Kết quả kiểm kê LAN | Chỉ trong RAM tới khi gửi được |

## Các mốc

| Mốc | Nội dung | Trạng thái |
|---|---|---|
| A0 | Khung, cấu hình, lệnh con, khóa máy, fingerprint, trạng thái máy | xong |
| A1 | Ký gói, mTLS, đăng ký → chờ duyệt → nhận chứng chỉ | xong (server M3 xong) |
| A2 | Heartbeat, bù lệch giờ, giãn nhịp khi server bận, nhiều địa chỉ server, cấu hình từ server; **gửi trạng thái máy trong heartbeat** (kể cả ổ vật lý, lỗi I/O, chỉ đọc, inode, nhiệt độ) | xong (chưa chạy thật) |
| A3 | Quét log liên tục (`internal/watch`): file trong /var/log (nhớ vị trí `scan/positions.json`, nhận ra logrotate / cắt ngắn, lần đầu bắt đầu từ cuối file), journald qua `journalctl -f -o json` (nhớ con trỏ `scan/journal.cursor`), hàng đợi trên đĩa `scan/queue.jsonl` (tối đa 5.000, đầy thì bỏ sự kiện thường cũ trước), gửi `POST /v1/logs`: sự kiện làm máy chuyển trạng thái (nặng hơn mức cảnh báo server đang thấy) sau ~1 giây, còn lại gom mỗi phút; tự nạp lại khi bộ rule / nhãn máy đổi | xong, đang chạy thật |
| A4 | Kéo rule có chữ ký: heartbeat trả bộ server gán, agent tải `GET /v1/rules/{tên@phiên bản}`, kiểm chữ ký, cài (lỗi thì 1 giờ sau thử lại) | xong |
| A5 | Cài đặt: script + systemd (giới hạn quyền, tài nguyên) xong; gói .deb để sau | một phần |
| A6 | Watchdog, cập nhật, quay về bản cũ, thay bản khung từ server | xong |

## Build

```bash
cd agent
go test ./...
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=0.1.0" -o bin/scs-agent ./cmd/scs-agent
```
