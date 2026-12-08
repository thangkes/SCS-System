-- Trước 07/12/2026 từ chối / thu hồi máy chỉ đóng "xin đăng ký", còn "gửi từ IP chưa khai báo" vẫn mở: trang Chờ duyệt
-- hiện thông tin cũ của máy không còn hoạt động. Đóng một lần các cảnh báo đó (từ nay setStatus / thay máy tự đóng).
UPDATE alerts a SET acked_at = now(), acked_by = 'dọn: máy đã từ chối / thu hồi'
FROM devices d
WHERE a.device_id = d.id AND a.acked_at IS NULL AND a.kind IN ('wan_ip_mismatch', 'enroll_request')
  AND d.status IN ('rejected', 'revoked');
