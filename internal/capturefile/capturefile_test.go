package capturefile

import "testing"

func TestNames(t *testing.T) {
	for _, tc := range []struct{ got, want string }{
		{PCAPName("cap-1"), "capture-cap-1.pcapng"},
		{IdentityName("cap-1"), "capture-cap-1.identity.json"},
		{ResultName("cap-1"), "capture-cap-1.result.json"},
		{PCAPName("*"), "capture-*.pcapng"},
	} {
		if tc.got != tc.want {
			t.Errorf("got %q, want %q", tc.got, tc.want)
		}
	}
}
