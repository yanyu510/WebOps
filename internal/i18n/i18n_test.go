package i18n

import "testing"

func TestNormalizeAndTranslate(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"", LangZH},
		{"zh-CN", LangZH},
		{"zh-CN,zh;q=0.9,en;q=0.8", LangZH},
		{"en", LangEN},
		{"en-US,en;q=0.9,zh-CN;q=0.8", LangEN},
		{"EN-gb", LangEN},
	}
	for _, tc := range cases {
		if got := Normalize(tc.raw); got != tc.want {
			t.Fatalf("Normalize(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	if got := T("en", "auth.invalid_credentials"); got != "Invalid username or password" {
		t.Fatalf("unexpected en message: %q", got)
	}
	if got := T("zh-CN", "auth.invalid_credentials"); got != "用户名或密码错误" {
		t.Fatalf("unexpected zh message: %q", got)
	}
	if got := T("en", "task.clear_summary", 5); got != "Cleared 5 task runs" {
		t.Fatalf("unexpected formatted en message: %q", got)
	}
	if got := T("zh-CN", "task.clear_summary", 5); got != "清空 5 条执行记录" {
		t.Fatalf("unexpected formatted zh message: %q", got)
	}

	// Verify zh and en catalogs have exact key parity
	for k := range zhCatalog {
		if _, ok := enCatalog[k]; !ok {
			t.Fatalf("key %q exists in zhCatalog but missing in enCatalog", k)
		}
	}
	for k := range enCatalog {
		if _, ok := zhCatalog[k]; !ok {
			t.Fatalf("key %q exists in enCatalog but missing in zhCatalog", k)
		}
	}

	nameEN, descEN, ok := BuiltinPlaybookText("en", "builtin-gpu-check")
	if !ok || nameEN == "" || descEN == "" {
		t.Fatalf("expected English builtin playbook text, got %q / %q", nameEN, descEN)
	}
	nameZH, descZH, ok := BuiltinPlaybookText("zh-CN", "builtin-gpu-check")
	if !ok || nameZH == "" || descZH == "" || nameZH == nameEN {
		t.Fatalf("expected distinct Chinese builtin playbook text, got %q / %q", nameZH, descZH)
	}
}
