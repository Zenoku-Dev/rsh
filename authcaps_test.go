package main

import "testing"

func TestCanSSH(t *testing.T) {
	cases := []struct {
		name string
		ar   *authResp
		want bool
	}{
		{"user with ssh cap", &authResp{Role: "user", Caps: []string{"console", "ssh"}}, true},
		{"admin without ssh cap", &authResp{Role: "admin", Caps: []string{"console"}}, false},
		{"user without caps", &authResp{Role: "user", Caps: []string{}}, false},
		{"legacy server admin", &authResp{Role: "admin", Caps: nil}, true},
		{"legacy server owner", &authResp{Role: "owner", Caps: nil}, true},
		{"legacy server user", &authResp{Role: "user", Caps: nil}, false},
		{"empty resp", &authResp{}, false},
		{"nil resp", nil, false},
	}
	for _, c := range cases {
		if got := canSSH(c.ar); got != c.want {
			t.Errorf("%s: canSSH=%v, want %v", c.name, got, c.want)
		}
	}
}

func TestSSHDeniedMsgEmptyRole(t *testing.T) {
	msg := sshDeniedMsg(&authResp{})
	if msg == "" || !contains(msg, "hash -r") {
		t.Fatalf("empty-role denial should hint at stale binary, got %q", msg)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
