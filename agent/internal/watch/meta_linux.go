//go:build linux

package watch

import (
	"os"
	"syscall"
	"time"
)

// fileMeta: chủ, nhóm, inode, ctime của file (Lstat / Stat). ok=false nếu không đọc được.
// ctime đổi mỗi lần nội dung hoặc thông tin file đổi và người dùng không đặt lại được (khác mtime: `touch -r`
// trả mtime về như cũ nhưng ctime vẫn mới) — chỉ root đổi giờ hệ thống mới làm giả được.
func fileMeta(fi os.FileInfo) (uid, gid uint32, ino uint64, ctime time.Time, ok bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, 0, time.Time{}, false
	}
	return st.Uid, st.Gid, st.Ino, time.Unix(int64(st.Ctim.Sec), int64(st.Ctim.Nsec)), true
}
