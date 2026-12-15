package manager

import (
	"testing"
)

func TestIsLinux54(t *testing.T) {
	entries := []struct {
		desc        string
		versionCode uint32
		expected    bool
	}{
		{"5.4.0", 5<<16 | 4<<8, true},
		{"5.4.17", 5<<16 | 4<<8 | 17, true},
		// 5.4.302, the sublevel is clamped to 255
		{"5.4.255", 5<<16 | 4<<8 | 255, true},
		{"5.3.0", 5<<16 | 3<<8, false},
		{"5.5.0", 5<<16 | 5<<8, false},
		{"5.10.0", 5<<16 | 10<<8, false},
		{"4.19.0", 4<<16 | 19<<8, false},
		{"6.4.0", 6<<16 | 4<<8, false},
	}

	for _, entry := range entries {
		t.Run(entry.desc, func(t *testing.T) {
			if res := isLinux54(entry.versionCode); res != entry.expected {
				t.Errorf("expected %v, got %v", entry.expected, res)
			}
		})
	}
}
