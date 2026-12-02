package app

import "testing"

func TestRuleTitle(t *testing.T) {
	store := map[string]string{"SCS-AGENT-UNCLEAN-01": "Tiêu đề của kho rule", "R-1": "Rule một"}
	cases := map[string]string{
		"R-1":                   "Rule một",
		"SCS-AGENT-UNCLEAN-01":  "Tiêu đề của kho rule", // kho rule thắng
		"SCS-AGENT-POWERKEY-01": "Máy bị tắt không đúng cách (nút nguồn / Ctrl+Alt+Del / quá nhiệt)",
		"KHONG-CO":              "",
	}
	for id, want := range cases {
		if got := ruleTitle(store, id); got != want {
			t.Fatalf("%s: %q, muốn %q", id, got, want)
		}
	}
	if ruleTitle(nil, "SCS-AGENT-FILECHG-01") == "" || ruleTitle(nil, "may.disk_full:/") == "" {
		t.Fatal("thiếu tiêu đề sẵn")
	}
}
