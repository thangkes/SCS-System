//go:build !linux

package watch

import (
	"os"
	"time"
)

// fileMeta: ngoài Linux chỉ có mtime (dùng thay ctime, đủ để chạy thử trên máy phát triển).
func fileMeta(fi os.FileInfo) (uid, gid uint32, ino uint64, ctime time.Time, ok bool) {
	return 0, 0, 0, fi.ModTime(), true
}
