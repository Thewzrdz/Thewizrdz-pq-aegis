package scan

import (
	"encoding/binary"
	"math/bits"
	"testing"
)

// TestOpensshKeyTypeHugeLength checks that a string length near 2^32 in an
// OPENSSH PRIVATE KEY container cannot wrap the uint32 slice bound and panic.
// The buffer is just over 4 GiB but only its first bytes are written, so the
// operating system backs almost none of it with real memory.
func TestOpensshKeyTypeHugeLength(t *testing.T) {
	if bits.UintSize < 64 {
		t.Skip("needs a 64-bit platform to build a 4 GiB slice")
	}
	if testing.Short() {
		t.Skip("allocates a 4 GiB slice")
	}
	magic := "openssh-key-v1\x00"
	const n = 1<<32 - 2 // 4+n wraps to 2 in uint32 arithmetic
	der := make([]byte, len(magic)+4+n+8)
	copy(der, magic)
	binary.BigEndian.PutUint32(der[len(magic):], n)
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("opensshKeyType panicked: %v", r)
		}
	}()
	if got := opensshKeyType(der); got != "" {
		t.Fatalf("opensshKeyType = %q, want empty", got)
	}
}
