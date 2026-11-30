-- Thông báo tức thời: đổi trạng thái xử lý sự cố (Chờ thông tin / Đã gửi report) cũng đẩy xuống mọi trình duyệt.
-- Luồng hỏi max(handling_at) vài giây một lần khi có người xem: chỉ mục để không quét cả bảng giai đoạn.
CREATE INDEX device_periods_handling_at ON device_periods (handling_at) WHERE handling_at IS NOT NULL;
