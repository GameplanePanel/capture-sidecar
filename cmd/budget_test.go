package main

import "testing"

func TestVolumeBudgetFromEnv(t *testing.T) {
	for _, test := range []struct {
		name, value string
		want        int64
	}{
		{"unset", "", defaultVolumeBudgetBytes},
		{"valid", "123456", 123456},
		{"not a number", "1Gi", defaultVolumeBudgetBytes},
		{"zero", "0", defaultVolumeBudgetBytes},
		{"negative", "-5", defaultVolumeBudgetBytes},
		{"overflow", "99999999999999999999", defaultVolumeBudgetBytes},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("CAPTURE_VOLUME_BUDGET_BYTES", test.value)
			if got := volumeBudgetFromEnv(); got != test.want {
				t.Fatalf("volumeBudgetFromEnv() = %d, want %d", got, test.want)
			}
		})
	}
}
