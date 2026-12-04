package main

import "testing"

func TestSplitGroupPath(t *testing.T) {
	cases := []struct {
		in, parent, last string
		wantErr          bool
	}{
		{"master/sharqey/password-manager-desktop", "master/sharqey", "password-manager-desktop", false},
		{"/master/sharqey/", "master", "sharqey", false},
		{"acme/infra", "acme", "infra", false},
		{"acme", "", "", true}, // root organizacji
		{"", "", "", true},
		{"/", "", "", true},
	}
	for _, c := range cases {
		parent, last, err := splitGroupPath(c.in)
		if (err != nil) != c.wantErr || parent != c.parent || last != c.last {
			t.Errorf("splitGroupPath(%q) = (%q, %q, %v), want (%q, %q, err=%v)", c.in, parent, last, err, c.parent, c.last, c.wantErr)
		}
	}
}
