package nodecapture

import (
	"strings"
	"testing"
)

func validConfig() Config {
	return Config{
		ServerUID:       "server-uid",
		CaptureUID:      "capture-uid",
		CaptureID:       "cap-1",
		PodUID:          "11111111-2222-3333-4444-555555555555",
		ContainerID:     "containerd://" + strings.Repeat("a", 64),
		Node:            "node-1",
		Filter:          "tcp port 25565",
		DurationSeconds: 60,
		MaxSizeBytes:    1024,
	}
}

func TestConfigValidateLimitBoundaries(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*Config)
		valid  bool
	}{
		{"baseline", func(*Config) {}, true},
		{"filter at max length", func(c *Config) { c.Filter = strings.Repeat("a", maxFilterLength) }, true},
		{"filter over max length", func(c *Config) { c.Filter = strings.Repeat("a", maxFilterLength+1) }, false},
		{"empty filter", func(c *Config) { c.Filter = "" }, false},
		{"duration 1", func(c *Config) { c.DurationSeconds = 1 }, true},
		{"duration 0", func(c *Config) { c.DurationSeconds = 0 }, false},
		{"duration at max", func(c *Config) { c.DurationSeconds = maxDurationSeconds }, true},
		{"duration over max", func(c *Config) { c.DurationSeconds = maxDurationSeconds + 1 }, false},
		{"size 1", func(c *Config) { c.MaxSizeBytes = 1 }, true},
		{"size 0", func(c *Config) { c.MaxSizeBytes = 0 }, false},
		{"size at max", func(c *Config) { c.MaxSizeBytes = maxSizeBytes }, true},
		{"size over max", func(c *Config) { c.MaxSizeBytes = maxSizeBytes + 1 }, false},
		{"empty node", func(c *Config) { c.Node = "" }, false},
		{"bad capture id", func(c *Config) { c.CaptureID = "../x" }, false},
		{"bad server uid", func(c *Config) { c.ServerUID = "a_b" }, false},
		{"bad pod uid", func(c *Config) { c.PodUID = "not-a-uid" }, false},
		{"non-containerd runtime", func(c *Config) { c.ContainerID = "docker://" + strings.Repeat("a", 64) }, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := validConfig()
			test.mutate(&c)
			if err := c.Validate(); (err == nil) != test.valid {
				t.Fatalf("Validate() = %v, want valid=%t", err, test.valid)
			}
		})
	}
}

func TestLimitConstantsMatchTheContract(t *testing.T) {
	// The operator and dashboard bound node captures to one hour and 900 MiB
	// with a 1 KiB filter; these must not drift silently.
	if maxFilterLength != 1024 || maxDurationSeconds != 3600 || maxSizeBytes != 900*1024*1024 {
		t.Fatalf("limits = %d/%d/%d, want 1024/3600/%d", maxFilterLength, maxDurationSeconds, maxSizeBytes, 900*1024*1024)
	}
	if StatusCompleted != "completed" || StatusFailed != "failed" {
		t.Fatalf("statuses = %q/%q, want completed/failed", StatusCompleted, StatusFailed)
	}
}
