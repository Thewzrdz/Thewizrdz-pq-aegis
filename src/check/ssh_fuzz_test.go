package check

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func seedFixtures(f *testing.F) {
	f.Helper()
	files, _ := filepath.Glob(filepath.Join("..", "..", "tests", "fixtures", "ssh", "*.bin"))
	if len(files) == 0 {
		f.Fatal("no SSH fixtures found")
	}
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
}

// checkNames asserts the RFC 4251 name rule on every returned name.
func checkNames(t *testing.T, k *KexInit) {
	t.Helper()
	for i, list := range [][]string{k.KexAlgorithms, k.ServerHostKeyAlgorithms, k.EncryptionClientToServer, k.EncryptionServerToClient,
		k.MACClientToServer, k.MACServerToClient, k.CompressionClientToServer, k.CompressionServerToClient} {
		for _, n := range list {
			if !validAlgName(n) {
				t.Fatalf("list %d returned invalid name %q", i, n)
			}
		}
	}
	for _, list := range [][]string{k.LanguagesClientToServer, k.LanguagesServerToClient} {
		for _, n := range list {
			if !validToken(n) {
				t.Fatalf("returned invalid language tag %q", n)
			}
		}
	}
}

func FuzzParseKexInit(f *testing.F) {
	f.Add(buildKexInit("curve25519-sha256,mlkem768x25519-sha256", "ssh-ed25519,rsa-sha2-512"))
	f.Add(buildKexInit("a,,b", ""))
	f.Add([]byte{msgKexInit})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, payload []byte) {
		k, err := ParseKexInit(payload)
		if err != nil {
			return
		}
		checkNames(t, k)
	})
}

// FuzzReadPacket feeds raw bytes (seeded with real captures) to ReadPacket
// and then to ParseKexInit, as CheckSSH does.
func FuzzReadPacket(f *testing.F) {
	seedFixtures(f)
	f.Add(packet(buildKexInit("curve25519-sha256", "ssh-ed25519")))
	f.Fuzz(func(t *testing.T, data []byte) {
		payload, err := ReadPacket(bytes.NewReader(data))
		if err != nil {
			return
		}
		if len(payload) == 0 || len(payload) > maxPacketLength {
			t.Fatalf("payload length %d", len(payload))
		}
		if k, err := ParseKexInit(payload); err == nil {
			checkNames(t, k)
		}
	})
}

func FuzzReadBanner(f *testing.F) {
	seedFixtures(f)
	for _, s := range []string{
		"SSH-2.0-OpenSSH_10.0\r\n", "welcome\r\nSSH-2.0-x\r\n", "SSH-1.99-x\n", "SSH-1.5-x\r\n",
		"SSH-2.0-x\x1b]0;t\x07\r\n", "\x16\x03\x01\x00\x02\x02\x28\r\n", "SSH-2.0-" + strings.Repeat("a", 260) + "\r\n",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := ReadBanner(bufio.NewReader(bytes.NewReader(data)))
		if err != nil && !errors.Is(err, ErrSSHv1Only) {
			return
		}
		// A banner was returned (with a nil error or the protocol 1 marker).
		if !strings.HasPrefix(got, "SSH-") || len(got) > maxIdentLen {
			t.Fatalf("bad banner %q (%d bytes)", got, len(got))
		}
		for i := 0; i < len(got); i++ {
			if got[i] < 0x20 || got[i] > 0x7e {
				t.Fatalf("banner %q has byte 0x%02x", got, got[i])
			}
		}
	})
}
