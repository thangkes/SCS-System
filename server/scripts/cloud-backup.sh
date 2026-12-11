#!/usr/bin/env bash
# cloud-backup.sh - bản sao lưu NGUYÊN server (DB, CA, khóa phát hành, server.env, dữ liệu) MÃ HÓA bằng mật khẩu,
# đẩy lên cloud bằng rclone; thử khôi phục (diễn tập) mà không đụng dữ liệu đang chạy (menu mục 18).
#
#   sudo bash scripts/cloud-backup.sh create [--remote REMOTE:thư-mục] [--keep N] [--keep-local] [--passphrase-file F]
#       Tạo scs-backup-<giờ>.tar.gz.gpg (gpg, AES-256, mật khẩu hỏi 2 lần), đẩy lên cloud, kiểm bản trên cloud
#       đúng kích thước + SHA-256 rồi XÓA bản trên máy này (--keep-local để giữ). Server KHÔNG dừng.
#   sudo bash scripts/cloud-backup.sh list [--remote REMOTE:thư-mục]       các bản trên cloud
#   sudo bash scripts/cloud-backup.sh get  --name <scs-backup-<giờ>.tar.gz.gpg | latest> [--remote ...] [--out DIR]
#       Tải một bản về /root/scs-backup-cloud (kiểm SHA-256)
#   sudo bash scripts/cloud-backup.sh drill --file <bản .gpg>
#       Diễn tập khôi phục: giải mã, kiểm gói, khôi phục DB vào DB TẠM (scs_restore_test) trong cùng PostgreSQL, so số
#       dòng từng bảng với DB đang chạy, kiểm có khóa CA / khóa phát hành / server.env, rồi xóa DB tạm và bản giải mã.
#   sudo bash scripts/cloud-backup.sh decrypt --file <bản .gpg> [--out DIR]
#       Giải mã ra scs-move-<giờ>.tar.gz — khôi phục server mới bằng: move-server.sh import --bundle <file>
#
# Cloud: rclone chạy bằng user gọi sudo (cấu hình của user đó, `rclone config` một lần). Thư mục cloud mặc định
# SCS_BACKUP_REMOTE trong server.env (vd. gdrive:scs-backup). --keep N: chỉ giữ N bản mới nhất trên cloud.
# Mật khẩu: tối thiểu 12 ký tự, KHÔNG lưu ở đâu (trừ khi tự đưa --passphrase-file, file của root quyền 600).
# Mất mật khẩu = không mở được bản sao lưu. Gói giống gói của move-server.sh (menu 20), nên khôi phục đi cùng đường
# chuyển server đã dùng thật.

if [ -z "${BASH_VERSION:-}" ]; then exec bash "$0" "$@"; fi

set -Eeuo pipefail

SERVER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_DIR="$(cd "$SERVER_DIR/.." && pwd)"
OPT_DIR=/opt/scs-server
ETC_DIR=/etc/scs-server
DATA_DIR=/var/lib/scs-server
COMPOSE_FILE="$SERVER_DIR/compose.dev.yml"
MANIFEST_VER=1
TEST_DB=scs_restore_test
tmp=""

if [[ -t 1 ]]; then
	C_RED=$'\e[31m' C_GRN=$'\e[32m' C_YEL=$'\e[33m' C_B=$'\e[1m' C_0=$'\e[0m'
else
	C_RED='' C_GRN='' C_YEL='' C_B='' C_0=''
fi
step() { printf '\n%s==> %s%s\n' "$C_B" "$*" "$C_0"; }
ok()   { printf '  %s✔%s %s\n' "$C_GRN" "$C_0" "$*"; }
warn() { printf '  %s!%s %s\n' "$C_YEL" "$C_0" "$*"; }
die() {
	printf '\n%s✖ LỖI: %s%s\n' "$C_RED$C_B" "$1" "$C_0" >&2
	[[ $# -gt 1 ]] && printf '  Cách xử lý: %s\n' "$2" >&2
	exit 1
}
trap 'die "Lệnh ở dòng $LINENO thất bại: $BASH_COMMAND" "Xem thông báo phía trên"' ERR

env_value() {
	local line
	line="$(grep -E "^(export[[:space:]]+)?$2=" "$1" 2>/dev/null | tail -n1 || true)"
	line="${line#*=}"
	line="$(sed -E 's/^[[:space:]]*//; s/^#.*//; s/[[:space:]]+#.*$//; s/[[:space:]]*$//' <<<"$line")"
	line="${line#\"}"; line="${line%\"}"
	printf '%s' "$line"
}

wipe() {
	local p
	for p in "$@"; do
		[[ -e "$p" ]] || continue
		if command -v shred >/dev/null; then
			find "$p" -type f -exec shred -u -z {} + 2>/dev/null || true
		fi
		rm -rf "$p"
	done
}

dc() { docker compose -f "$COMPOSE_FILE" "$@"; }
psql_as() { dc exec -T postgres psql -U "$DB_USER" -v ON_ERROR_STOP=1 -X -q "$@"; }

MODE="${1:-}"
if [[ -z "$MODE" || "$MODE" == -h || "$MODE" == --help ]]; then sed -n '2,26p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0; fi
shift
REMOTE="" KEEP="" KEEP_LOCAL=0 PASSFILE="" FILE="" NAME="" OUT=""
while [[ $# -gt 0 ]]; do
	case "$1" in
		--remote) REMOTE="$2"; shift 2 ;;
		--keep) KEEP="$2"; shift 2 ;;
		--keep-local) KEEP_LOCAL=1; shift ;;
		--passphrase-file) PASSFILE="$2"; shift 2 ;;
		--file) FILE="$2"; shift 2 ;;
		--name) NAME="$2"; shift 2 ;;
		--out) OUT="$2"; shift 2 ;;
		*) die "Không hiểu tùy chọn: $1" "Xem: bash $0 --help" ;;
	esac
done

[[ $EUID -eq 0 ]] || die "Cần chạy bằng sudo" "sudo bash $0 $MODE ..."
command -v gpg >/dev/null || die "Thiếu gpg" "sudo apt install gnupg"
ENV_FILE="$ETC_DIR/server.env"
DB_USER="$(env_value "$ENV_FILE" SCS_DB_USER)"; DB_USER="${DB_USER:-scs}"
DB_NAME="$(env_value "$ENV_FILE" SCS_DB_NAME)"; DB_NAME="${DB_NAME:-scs}"
[[ "$DB_USER" =~ ^[A-Za-z0-9_]+$ && "$DB_NAME" =~ ^[A-Za-z0-9_]+$ ]] || die "SCS_DB_USER / SCS_DB_NAME lạ"
[[ -n "$REMOTE" ]] || REMOTE="$(env_value "$ENV_FILE" SCS_BACKUP_REMOTE)"
RUNAS="${SUDO_USER:-}"

# ----------------------------------------------------------------------- mật khẩu
PASS=""
read_pass() { # $1 = 1 thì hỏi 2 lần (tạo bản mới)
	if [[ -n "$PASSFILE" ]]; then
		[[ -f "$PASSFILE" && ! -L "$PASSFILE" ]] || die "Không đọc được --passphrase-file"
		[[ "$(stat -c '%u %a' "$PASSFILE")" == "0 600" || "$(stat -c '%u %a' "$PASSFILE")" == "0 400" ]] ||
			die "File mật khẩu phải của root, quyền 600" "sudo chown root:root $PASSFILE && sudo chmod 600 $PASSFILE"
		PASS="$(head -n1 "$PASSFILE")"
	else
		[[ -t 0 ]] || die "Cần nhập mật khẩu ở terminal (hoặc --passphrase-file)"
		read -r -s -p "  Mật khẩu mã hóa bản sao lưu: " PASS; echo
		if [[ "${1:-0}" == 1 ]]; then
			local again
			read -r -s -p "  Nhập lại mật khẩu: " again; echo
			[[ "$PASS" == "$again" ]] || die "Hai lần nhập không khớp"
		fi
	fi
	[[ ${#PASS} -ge 12 ]] || die "Mật khẩu cần ít nhất 12 ký tự"
}
# Mật khẩu đi qua pipe (fd 3), không qua dòng lệnh / biến môi trường / file tạm.
gpg_enc() { gpg --batch --yes --quiet --pinentry-mode loopback --passphrase-fd 3 --symmetric --cipher-algo AES256 \
	--s2k-mode 3 --s2k-digest-algo SHA512 --s2k-count 65011712 --compress-algo none -o "$2" "$1" 3< <(printf '%s' "$PASS"); }
gpg_dec() { gpg --batch --yes --quiet --pinentry-mode loopback --passphrase-fd 3 -o "$2" --decrypt "$1" 3< <(printf '%s' "$PASS"); }

# ----------------------------------------------------------------------- rclone (user gọi sudo)
need_rclone() {
	[[ -n "$REMOTE" ]] || die "Chưa có thư mục cloud" "Thêm SCS_BACKUP_REMOTE=<remote>:<thư mục> vào $ENV_FILE, hoặc --remote"
	[[ "$REMOTE" =~ ^[A-Za-z0-9_.-]+:[A-Za-z0-9_./-]*$ ]] || die "--remote phải dạng tên-remote:thư-mục (vd. gdrive:scs-backup)"
	[[ -n "$RUNAS" && "$RUNAS" != root ]] || die "Chạy bằng sudo từ user thường đã cấu hình rclone" "Đăng nhập user đó rồi sudo bash $0 ..."
	command -v rclone >/dev/null || die "Thiếu rclone" "sudo apt install rclone; rồi (user thường) rclone config"
	sudo -u "$RUNAS" rclone listremotes 2>/dev/null | grep -qx "${REMOTE%%:*}:" ||
		die "User $RUNAS chưa có remote \"${REMOTE%%:*}\" trong rclone" "Chạy (không sudo): rclone config"
}
rc() { sudo -u "$RUNAS" rclone "$@"; }

# Tệp làm việc: thư mục 700 của root; bản đã mã hóa chuyển sang thư mục của user để rclone đọc.
mk_tmp() {
	tmp="$(mktemp -d /root/scs-cloud.XXXXXX)"
	chmod 700 "$tmp"
	trap '[[ -n "$tmp" ]] && wipe "$tmp"' EXIT
}

# ======================================================================= create
do_create() {
	[[ -x "$OPT_DIR/scs-server" && -f "$ENV_FILE" ]] || die "Máy này chưa cài SCS-Server"
	[[ -z "$KEEP" || ( "$KEEP" =~ ^[0-9]+$ && "$KEEP" -ge 1 && "$KEEP" -le 365 ) ]] || die "--keep phải từ 1 tới 365"
	need_rclone
	read_pass 1
	mk_tmp
	local version stamp name enc
	version="$("$OPT_DIR/scs-server" version 2>/dev/null || echo "?")"
	stamp="$(date +%Y%m%d-%H%M%S)"
	name="scs-backup-$stamp.tar.gz"
	enc="$name.gpg"

	step "1. Gom dữ liệu (server vẫn chạy)"
	mkdir -p "$tmp/pack/db"
	bash "$SERVER_DIR/scripts/backup-db.sh" --dir "$tmp/pack/db" --reason cloud >/dev/null || die "Sao lưu DB thất bại"
	local dump
	dump="$(find "$tmp/pack/db" -name '*.sql.gz' -type f | head -n1)"
	[[ -s "$dump" ]] || die "Không thấy bản sao lưu DB"
	mv "$dump" "$tmp/pack/db/scs.sql.gz"
	{
		echo "manifest=$MANIFEST_VER"
		echo "version=$version"
		echo "commit=$(git -C "$REPO_DIR" rev-parse "${version%-dirty}^{commit}" 2>/dev/null || echo "")"
		echo "created=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
		echo "db_user=$DB_USER"
		echo "db_name=$DB_NAME"
		echo "kind=cloud-backup"
	} >"$tmp/pack/MANIFEST"
	# Bỏ bản agent đã build (lớn, build lại được bằng menu 19); giữ khóa, cấu hình, kho rule, cụm.
	tar -C / -cpf "$tmp/pack/files.tar" --exclude=var/lib/scs-server/agent-releases etc/scs-server var/lib/scs-server
	tar -C "$tmp/pack" -czf "$tmp/$name" MANIFEST db/scs.sql.gz files.tar
	wipe "$tmp/pack"
	ok "Gói: $(du -h "$tmp/$name" | cut -f1) (DB + $ETC_DIR + $DATA_DIR, trừ agent-releases)"

	step "2. Mã hóa (gpg, AES-256, mật khẩu)"
	gpg_enc "$tmp/$name" "$tmp/$enc"
	wipe "$tmp/$name"
	# Kiểm mở lại được bằng đúng mật khẩu trước khi đẩy đi.
	gpg_dec "$tmp/$enc" - | tar -tzf - >/dev/null || die "Bản mã hóa không mở lại được"
	(cd "$tmp" && sha256sum "$enc" >"$enc.sha256")
	ok "$enc ($(du -h "$tmp/$enc" | cut -f1)), mở lại thử được"

	step "3. Đẩy lên $REMOTE"
	local up
	up="$(sudo -u "$RUNAS" mktemp -d)"
	install -o "$RUNAS" -m 600 "$tmp/$enc" "$tmp/$enc.sha256" "$up/"
	if ! rc copy "$up/$enc" "$REMOTE/" || ! rc copy "$up/$enc.sha256" "$REMOTE/"; then
		rm -rf "$up"
		die "rclone không đẩy được" "Kiểm mạng / quyền remote: rclone lsd ${REMOTE%%:*}: (user $RUNAS)"
	fi
	# Kiểm bản trên cloud: kích thước, rồi tải lại so SHA-256 (cloud nào cũng làm được).
	local size rsize
	size="$(stat -c %s "$tmp/$enc")"
	rsize="$(rc lsjson "$REMOTE/$enc" 2>/dev/null | grep -oE '"Size":[0-9]+' | head -n1 | cut -d: -f2)"
	[[ "$rsize" == "$size" ]] || { rm -rf "$up"; die "Kích thước trên cloud ($rsize) khác bản gốc ($size)" "Chạy lại create"; }
	rm -f "$up/$enc"
	rc copyto "$REMOTE/$enc" "$up/$enc" || { rm -rf "$up"; die "Không tải lại được để kiểm"; }
	(cd "$up" && sha256sum -c --quiet "$enc.sha256") || { rm -rf "$up"; die "SHA-256 bản trên cloud KHÔNG khớp" "Chạy lại create"; }
	rm -rf "$up"
	ok "Đã đẩy, bản trên cloud khớp SHA-256 $(cut -c1-16 "$tmp/$enc.sha256")…"

	if [[ $KEEP_LOCAL -eq 1 ]]; then
		install -d -m 700 /root/scs-backup-cloud
		mv "$tmp/$enc" "$tmp/$enc.sha256" /root/scs-backup-cloud/
		ok "Giữ bản trên máy: /root/scs-backup-cloud/$enc"
	fi
	wipe "$tmp"; trap - EXIT
	[[ $KEEP_LOCAL -eq 1 ]] || ok "Đã xóa bản tạm trên máy này"

	if [[ -n "$KEEP" ]]; then
		step "4. Chỉ giữ $KEEP bản mới nhất trên cloud"
		local old
		mapfile -t old < <(rc lsf --files-only --include 'scs-backup-*.tar.gz.gpg' "$REMOTE/" | sort -r | tail -n +$((KEEP + 1)))
		for f in "${old[@]}"; do
			rc deletefile "$REMOTE/$f" && rc deletefile "$REMOTE/$f.sha256" 2>/dev/null || true
			ok "Đã xóa bản cũ: $f"
		done
	fi
	echo
	echo "  Nhớ: mất mật khẩu là KHÔNG mở được bản này. Nên diễn tập: menu 18 → Thử khôi phục."
}

# ======================================================================= list / get
do_list() {
	need_rclone
	echo "  Các bản trên $REMOTE (mới nhất trước):"
	rc lsl --include 'scs-backup-*.tar.gz.gpg' "$REMOTE/" | sort -k2,3 -r | awk '{printf "    %-45s %10.1f MB  %s %s\n", $4, $1/1048576, $2, substr($3,1,8)}'
}

do_get() {
	need_rclone
	if [[ "$NAME" == latest ]]; then
		NAME="$(rc lsf --files-only --include 'scs-backup-*.tar.gz.gpg' "$REMOTE/" | sort -r | head -n1)"
		[[ -n "$NAME" ]] || die "Chưa có bản nào trên $REMOTE"
	fi
	[[ "$NAME" =~ ^scs-backup-[0-9]{8}-[0-9]{6}\.tar\.gz\.gpg$ ]] || die "--name phải là tên bản trên cloud (xem: list)"
	local dir="${OUT:-/root/scs-backup-cloud}" up
	install -d -m 700 "$dir"
	up="$(sudo -u "$RUNAS" mktemp -d)"
	rc copy "$REMOTE/$NAME" "$up/" && rc copy "$REMOTE/$NAME.sha256" "$up/" || { rm -rf "$up"; die "Không tải được $NAME"; }
	(cd "$up" && sha256sum -c --quiet "$NAME.sha256") || { rm -rf "$up"; die "SHA-256 KHÔNG khớp"; }
	install -m 600 "$up/$NAME" "$up/$NAME.sha256" "$dir/"
	rm -rf "$up"
	ok "Đã tải về $dir/$NAME (SHA-256 khớp)"
	echo "  Diễn tập: sudo bash $0 drill --file $dir/$NAME"
}

# ======================================================================= decrypt
open_bundle() { # giải mã $FILE vào $tmp/bundle.tar.gz, kiểm MANIFEST
	[[ -f "$FILE" ]] || die "Không thấy file: $FILE"
	if [[ -f "$FILE.sha256" ]]; then
		(cd "$(dirname "$FILE")" && sha256sum -c --quiet "$(basename "$FILE").sha256") || die "SHA-256 của $FILE KHÔNG khớp"
		ok "SHA-256 khớp"
	fi
	read_pass 0
	gpg_dec "$FILE" "$tmp/bundle.tar.gz" 2>/dev/null || die "Không giải mã được (sai mật khẩu hoặc file hỏng)"
	tar -C "$tmp" -xzf "$tmp/bundle.tar.gz" MANIFEST || die "Gói không có MANIFEST"
	grep -qx "manifest=$MANIFEST_VER" "$tmp/MANIFEST" || die "Gói không đúng định dạng"
	ok "Giải mã được: $(grep -E '^(version|created)=' "$tmp/MANIFEST" | tr '\n' ' ')"
}

do_decrypt() {
	mk_tmp
	open_bundle
	local dir="${OUT:-${SUDO_USER:+$(getent passwd "$SUDO_USER" | cut -d: -f6)}}" name
	dir="${dir:-/root}"
	name="scs-move-$(date +%Y%m%d-%H%M%S).tar.gz"
	install -m 600 ${SUDO_USER:+-o "$SUDO_USER"} "$tmp/bundle.tar.gz" "$dir/$name"
	wipe "$tmp"; trap - EXIT
	ok "Gói đã giải mã: $dir/$name (chứa khóa CA, khóa phát hành, mật khẩu: xóa bằng shred -u khi xong)"
	echo "  Khôi phục lên server MỚI (đã chạy menu 1 → 2, chưa chạy 3):"
	echo "    sudo bash scripts/move-server.sh import --bundle $dir/$name --wan-ip <IP WAN> [--lan-ip <IP LAN>]"
}

# ======================================================================= drill
do_drill() {
	[[ -r "$COMPOSE_FILE" ]] || die "Không thấy $COMPOSE_FILE"
	dc ps --status running -q postgres 2>/dev/null | grep -q . || die "Container postgres không chạy"
	mk_tmp
	step "1. Mở bản sao lưu"
	open_bundle
	tar -C "$tmp" -xzf "$tmp/bundle.tar.gz" db/scs.sql.gz files.tar
	gzip -t "$tmp/db/scs.sql.gz" || die "Bản DB trong gói hỏng"
	ok "Bản DB đọc được ($(du -h "$tmp/db/scs.sql.gz" | cut -f1))"

	step "2. Kiểm khóa và cấu hình trong gói"
	local files miss=0 f
	files="$(tar -tf "$tmp/files.tar")"
	for f in etc/scs-server/server.env; do
		grep -qx "$f" <<<"$files" && ok "$f" || { warn "THIẾU $f"; miss=1; }
	done
	if grep -qE '^etc/scs-server/pki/.+\.key$|^var/lib/scs-server/.*pki/.+\.key$' <<<"$files"; then
		ok "Có khóa trong pki: $(grep -E 'pki/.+\.key$' <<<"$files" | xargs -n1 basename | sort -u | tr '\n' ' ')"
	else
		warn "THIẾU khóa CA / khóa phát hành (*.key trong pki)"; miss=1
	fi

	step "3. Khôi phục DB vào DB tạm $TEST_DB (DB đang chạy không bị đụng)"
	psql_as -d postgres -c "DROP DATABASE IF EXISTS $TEST_DB;" >/dev/null
	psql_as -d postgres -c "CREATE DATABASE $TEST_DB;" >/dev/null
	trap 'psql_as -d postgres -c "DROP DATABASE IF EXISTS '"$TEST_DB"';" >/dev/null 2>&1 || true; [[ -n "$tmp" ]] && wipe "$tmp"' EXIT
	psql_as -d "$TEST_DB" -c "CREATE EXTENSION IF NOT EXISTS timescaledb; SELECT timescaledb_pre_restore();" >/dev/null
	local t0=$SECONDS
	gzip -dc "$tmp/db/scs.sql.gz" | dc exec -T postgres psql -U "$DB_USER" -d "$TEST_DB" -X -q >/dev/null 2>"$tmp/restore.err" || true
	psql_as -d "$TEST_DB" -c "SELECT timescaledb_post_restore();" >/dev/null
	local nerr
	nerr="$(grep -c 'ERROR' "$tmp/restore.err" || true)"
	if [[ "$nerr" -gt 0 ]]; then
		warn "$nerr lỗi khi khôi phục (đầu danh sách):"; grep 'ERROR' "$tmp/restore.err" | head -n 5 | sed 's/^/      /'
	else
		ok "Khôi phục xong trong $((SECONDS - t0)) giây, không lỗi"
	fi

	step "4. So số dòng với DB đang chạy (DB đang chạy nhiều hơn chút là bình thường: có dữ liệu mới sau lúc sao lưu)"
	local q="SELECT format('%s.%s', schemaname, relname) FROM pg_stat_user_tables WHERE schemaname='public' AND relname NOT LIKE '\_%' ORDER BY 1"
	local t live rest bad=0 empty=0
	printf '    %-36s %12s %12s\n' "Bảng" "Bản sao lưu" "Đang chạy"
	while read -r t; do
		[[ -n "$t" ]] || continue
		rest="$(psql_as -d "$TEST_DB" -At -c "SELECT count(*) FROM $t" 2>/dev/null || echo "?")"
		live="$(psql_as -d "$DB_NAME" -At -c "SELECT count(*) FROM $t" 2>/dev/null || echo "?")"
		printf '    %-36s %12s %12s\n' "${t#public.}" "$rest" "$live"
		[[ "$rest" == "?" ]] && bad=1
		[[ "$rest" == 0 && "$live" != 0 && "$live" != "?" ]] && empty=1
	done < <(psql_as -d "$TEST_DB" -At -c "$q")
	psql_as -d postgres -c "DROP DATABASE IF EXISTS $TEST_DB;" >/dev/null
	wipe "$tmp"; tmp=""; trap - EXIT
	ok "Đã xóa DB tạm và bản giải mã"

	echo
	if [[ $miss -eq 0 && $bad -eq 0 && $empty -eq 0 && "$nerr" -eq 0 ]]; then
		printf '  %s✔ DIỄN TẬP ĐẠT%s: bản sao lưu mở được, DB khôi phục đủ bảng, có khóa và cấu hình.\n' "$C_GRN$C_B" "$C_0"
	else
		printf '  %s✖ DIỄN TẬP CHƯA ĐẠT%s: xem các dòng THIẾU / lỗi ở trên.\n' "$C_RED$C_B" "$C_0"
		exit 1
	fi
}

case "$MODE" in
	create) do_create ;;
	list) do_list ;;
	get) do_get ;;
	decrypt) do_decrypt ;;
	drill) do_drill ;;
	*) die "Không có lệnh \"$MODE\"" "create | list | get | drill | decrypt (xem --help)" ;;
esac
