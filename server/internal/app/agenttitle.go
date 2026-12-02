package app

// Tiêu đề sẵn cho sự kiện agent tự sinh (không qua bộ rule, nên không có trong kho rule để tra tiêu đề). Kho rule có
// rule cùng mã kèm tiêu đề thì tiêu đề kho rule được dùng (người viết rule đổi được cách gọi).
var agentTitles = map[string]string{
	"SCS-AGENT-FILECHG-01":   "File hệ thống bị thay đổi",
	"SCS-AGENT-SSHKEY-01":    "Cửa đăng nhập SSH trong thư mục agent (đã xóa)",
	"SCS-AGENT-LOGTAMPER-01": "File log bị cắt / thay / xóa",
	"SCS-AGENT-UNCLEAN-01":   "Máy tắt đột ngột",
	"SCS-AGENT-POWERKEY-01":  "Máy bị tắt không đúng cách (nút nguồn / Ctrl+Alt+Del / quá nhiệt)",
}

// AgentTitle: tiêu đề sẵn của mã sự kiện agent tự sinh ("" nếu không phải).
func AgentTitle(rule string) string { return agentTitles[rule] }

// ruleTitle: tiêu đề hiển thị của một mã rule: sự kiện sức khỏe "may.*" → tiêu đề sức khỏe; còn lại kho rule trước,
// rồi tiêu đề sẵn của sự kiện agent tự sinh.
func ruleTitle(titles map[string]string, rule string) string {
	if t := HealthTitle(rule); t != "" {
		return t
	}
	if t := titles[rule]; t != "" {
		return t
	}
	return AgentTitle(rule)
}
