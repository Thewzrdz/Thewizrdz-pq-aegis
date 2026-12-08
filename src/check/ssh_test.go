package check

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "tests", "fixtures", "ssh", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// replayServer sends data to every client right after reading its identification line.
func replayServer(t *testing.T, data []byte) Target {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				_, _ = bufio.NewReader(c).ReadString('\n')
				_, _ = c.Write(data)
			}()
		}
	}()
	return addrTarget(t, ln.Addr())
}

// buildKexInit builds a payload with the given kex and host key lists.
func buildKexInit(kex, hostKeys string) []byte {
	p := []byte{msgKexInit}
	p = append(p, make([]byte, 16)...)
	lists := []string{kex, hostKeys, "aes256-ctr", "aes256-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""}
	for _, l := range lists {
		p = binary.BigEndian.AppendUint32(p, uint32(len(l)))
		p = append(p, l...)
	}
	p = append(p, 0, 0, 0, 0, 0)
	return p
}

func packet(payload []byte) []byte {
	pad := 8 - (len(payload)+5)%8
	if pad < 4 {
		pad += 8
	}
	out := binary.BigEndian.AppendUint32(nil, uint32(len(payload)+pad+1))
	out = append(out, byte(pad))
	out = append(out, payload...)
	return append(out, make([]byte, pad)...)
}

func TestSSHRecordedFixtures(t *testing.T) {
	cases := []struct {
		file       string
		banner     string
		wantHybrid []string
		verdict    Verdict
	}{
		{"github.bin", "SSH-2.0-91c8027f", []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}, Partial},
		{"gitlab.bin", "SSH-2.0-GitLab-SSHD", []string{"mlkem768x25519-sha256"}, Partial},
		{"github-no-hybrid-derived.bin", "SSH-2.0-91c8027f", []string{}, NotReady},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			tg := replayServer(t, fixture(t, c.file))
			res, err := CheckSSH(tg, testOpts)
			if err != nil {
				t.Fatal(err)
			}
			s := res.SSH
			if res.Verdict != c.verdict {
				t.Errorf("verdict %s, want %s (%s)", res.Verdict, c.verdict, res.VerdictReason)
			}
			if s.Banner != c.banner {
				t.Errorf("banner %q, want %q", s.Banner, c.banner)
			}
			if strings.Join(s.HybridKexAlgorithms, ",") != strings.Join(c.wantHybrid, ",") {
				t.Errorf("hybrid %v, want %v", s.HybridKexAlgorithms, c.wantHybrid)
			}
			if s.HybridKexOffered != (len(c.wantHybrid) > 0) {
				t.Errorf("HybridKexOffered = %v", s.HybridKexOffered)
			}
			if len(s.KexAlgorithms) == 0 || len(s.HostKeyAlgorithms) == 0 {
				t.Errorf("lists empty: %+v", s)
			}
			for _, h := range s.HostKeyAlgorithms {
				if h.Classification != ClassClassical {
					t.Errorf("host key %s classified %s", h.Name, h.Classification)
				}
			}
			if !s.OfferedNotNegotiated || len(res.Notes) == 0 || !strings.Contains(res.Notes[0], "OFFERS") {
				t.Errorf("result must state that SSH results are offers: %v", res.Notes)
			}
		})
	}
}

func TestParseKexInit(t *testing.T) {
	ki, err := ParseKexInit(buildKexInit("curve25519-sha256,mlkem768x25519-sha256", "ssh-ed25519"))
	if err != nil {
		t.Fatal(err)
	}
	if len(ki.KexAlgorithms) != 2 || ki.KexAlgorithms[1] != "mlkem768x25519-sha256" || ki.ServerHostKeyAlgorithms[0] != "ssh-ed25519" {
		t.Errorf("%+v", ki)
	}
	if len(ki.LanguagesClientToServer) != 0 || ki.FirstKexPacketFollows {
		t.Errorf("%+v", ki)
	}
}

func TestParseKexInitMalformed(t *testing.T) {
	good := buildKexInit("a", "b")
	wrongType := append([]byte{21}, good[1:]...)
	badLen := append([]byte(nil), good...)
	binary.BigEndian.PutUint32(badLen[17:], 0xffffffff) // first list claims 4 GiB
	emptyName := buildKexInit("a,,b", "x")
	space := buildKexInit("a b", "x")

	for name, tc := range map[string]struct {
		in   []byte
		want error
	}{
		"empty":          {nil, ErrTruncated},
		"type only":      {[]byte{msgKexInit}, ErrTruncated},
		"short cookie":   {good[:10], ErrTruncated},
		"cut in lists":   {good[:30], ErrTruncated},
		"no trailer":     {good[:len(good)-5], ErrTruncated},
		"cut trailer":    {good[:len(good)-1], ErrTruncated},
		"wrong msg type": {wrongType, ErrMalformed},
		"list overruns":  {badLen, ErrTruncated},
		"empty name":     {emptyName, ErrMalformed},
		"space in name":  {space, ErrMalformed},
	} {
		_, err := ParseKexInit(tc.in)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
	// Every truncation of a valid packet must fail cleanly, never panic.
	for i := 0; i < len(good)-1; i++ {
		if _, err := ParseKexInit(good[:i]); err == nil {
			t.Errorf("truncation at %d parsed without error", i)
		}
	}
}

func TestReadPacket(t *testing.T) {
	pl := buildKexInit("a", "b")
	got, err := ReadPacket(bytes.NewReader(packet(pl)))
	if err != nil || !bytes.Equal(got, pl) {
		t.Fatalf("round trip failed: %v", err)
	}
	pkt := packet(pl)
	if _, err := ReadPacket(bytes.NewReader(pkt[:len(pkt)-3])); !errors.Is(err, ErrTruncated) {
		t.Errorf("truncated body: %v", err)
	}
	if _, err := ReadPacket(bytes.NewReader(pkt[:3])); !errors.Is(err, ErrTruncated) {
		t.Errorf("truncated header: %v", err)
	}
	huge := binary.BigEndian.AppendUint32(nil, maxPacketLength+1)
	huge = append(huge, 4)
	if _, err := ReadPacket(bytes.NewReader(huge)); !errors.Is(err, ErrMalformed) {
		t.Errorf("oversize: %v", err)
	}
	zero := []byte{0, 0, 0, 1, 0}
	if _, err := ReadPacket(bytes.NewReader(zero)); !errors.Is(err, ErrMalformed) {
		t.Errorf("tiny length: %v", err)
	}
	badPad := []byte{0, 0, 0, 6, 200, 1, 2, 3, 4, 5}
	if _, err := ReadPacket(bytes.NewReader(badPad)); !errors.Is(err, ErrMalformed) {
		t.Errorf("bad padding: %v", err)
	}
}

func TestReadBanner(t *testing.T) {
	br := func(s string) *bufio.Reader { return bufio.NewReader(strings.NewReader(s)) }
	if b, err := ReadBanner(br("SSH-2.0-OpenSSH_10.0\r\n")); err != nil || b != "SSH-2.0-OpenSSH_10.0" {
		t.Errorf("%q %v", b, err)
	}
	if b, err := ReadBanner(br("welcome\r\nSSH-2.0-x\r\n")); err != nil || b != "SSH-2.0-x" {
		t.Errorf("pre-banner line: %q %v", b, err)
	}
	if _, err := ReadBanner(br("SSH-2.0-no newline")); !errors.Is(err, ErrTruncated) {
		t.Errorf("no newline: %v", err)
	}
	if _, err := ReadBanner(br("\x16\x03\x01\x00\x02\x02\x28\r\n")); !errors.Is(err, ErrMalformed) {
		t.Errorf("binary reply: %v", err)
	}
	if _, err := ReadBanner(br(strings.Repeat("x", 1000))); !errors.Is(err, ErrMalformed) {
		t.Errorf("long line: %v", err)
	}
	if _, err := ReadBanner(br("")); !errors.Is(err, ErrTruncated) {
		t.Errorf("empty: %v", err)
	}
}

func TestSSHBadServers(t *testing.T) {
	good := fixture(t, "github.bin")
	cut := good[:len(good)-100]
	cases := map[string][]byte{
		"not ssh":        []byte("HTTP/1.1 400 Bad Request\r\n\r\n"),
		"truncated":      cut,
		"banner only":    []byte("SSH-2.0-x\r\n"),
		"wrong msg type": append([]byte("SSH-2.0-x\r\n"), packet([]byte{21, 0, 0, 0, 0})...),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			res, err := CheckSSH(replayServer(t, data), testOpts)
			ce, ok := err.(*CheckError)
			if !ok || ce.Kind != KindNotService {
				t.Fatalf("err = %v, want not-a-service", err)
			}
			if res.Verdict != NotChecked || !strings.Contains(res.VerdictReason, "not checked") {
				t.Errorf("verdict %s / %q", res.Verdict, res.VerdictReason)
			}
		})
	}
}

func TestClassifyHostKey(t *testing.T) {
	for n, want := range map[string]string{
		"ssh-ed25519": ClassClassical, "rsa-sha2-512": ClassClassical, "ssh-rsa": ClassClassical,
		"ecdsa-sha2-nistp256": ClassClassical, "ssh-ed25519-cert-v01@openssh.com": ClassClassical,
		"sk-ssh-ed25519@openssh.com": ClassClassical, "ssh-mldsa65": ClassUnknown, "": ClassUnknown,
	} {
		if got := ClassifyHostKey(n); got != want {
			t.Errorf("%q: %s, want %s", n, got, want)
		}
	}
}

func TestIsHybridKex(t *testing.T) {
	for _, n := range []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"} {
		if !IsHybridKex(n) {
			t.Errorf("%s should be hybrid", n)
		}
	}
	for _, n := range []string{"curve25519-sha256", "ecdh-sha2-nistp256", "diffie-hellman-group14-sha256", ""} {
		if IsHybridKex(n) {
			t.Errorf("%s should not be hybrid", n)
		}
	}
}

var _ = io.EOF

// H3 parse time: RFC 4253 section 4.2 identification strings.
func TestReadBannerRFC4253(t *testing.T) {
	br := func(s string) *bufio.Reader { return bufio.NewReader(strings.NewReader(s)) }
	line := func(n int) string { // identification string of n bytes in total including CR LF
		return "SSH-2.0-" + strings.Repeat("a", n-2-len("SSH-2.0-")) + "\r\n"
	}
	good := []string{
		"SSH-2.0-OpenSSH_10.0 Ubuntu-1\r\n",
		"SSH-2.0-billsSSH_3.6.3q3\r\n", // the RFC's own example
		"SSH-2.0-Cisco-1.25\r\n",
		"SSH-1.99-OpenSSH_3.9\n", // 1.99 means 2.0 too; bare LF is tolerated (section 5)
		line(255),                // exactly 255 bytes including CR LF
	}
	for _, g := range good {
		want := strings.TrimRight(g, "\r\n")
		if got, err := ReadBanner(br(g)); err != nil || got != want {
			t.Errorf("%q: got %q, %v", g, got, err)
		}
	}
	bad := map[string]string{
		"256 bytes with CR LF":   line(256),
		"control char (ESC)":     "SSH-2.0-x\x1b]0;title\x07\r\n",
		"TAB":                    "SSH-2.0-x\ty\r\n",
		"NUL":                    "SSH-2.0-x\x00y\r\n",
		"non-ASCII":              "SSH-2.0-caf\xc3\xa9\r\n",
		"bare CR inside":         "SSH-2.0-x\ry\r\n",
		"no protoversion":        "SSH-\r\n",
		"no softwareversion":     "SSH-2.0\r\n",
		"empty softwareversion":  "SSH-2.0-\r\n",
		"protoversion 3.0":       "SSH-3.0-x\r\n",
		"protoversion 2.1":       "SSH-2.1-x\r\n",
		"protoversion with text": "SSH-2.0abc-x\r\n",
	}
	for name, in := range bad {
		if got, err := ReadBanner(br(in)); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: got %q, %v, want ErrMalformed", name, got, err)
		}
	}
	// 1.x other than 1.99: the string comes back together with ErrSSHv1Only.
	got, err := ReadBanner(br("SSH-1.5-OldSSH\r\n"))
	if !errors.Is(err, ErrSSHv1Only) || got != "SSH-1.5-OldSSH" {
		t.Errorf("SSH-1.5: %q, %v", got, err)
	}
	// The line limit is on the identification string only: a long pre-banner line is not an identification string.
	if _, err := ReadBanner(br(strings.Repeat("x", 300) + "\r\nSSH-2.0-x\r\n")); !errors.Is(err, ErrMalformed) {
		t.Errorf("long pre-banner line: %v", err)
	}
}

// H3 parse time: RFC 4251 section 6 algorithm names.
func TestParseKexInitNameRules(t *testing.T) {
	ok := []string{"curve25519-sha256", "sntrup761x25519-sha512@openssh.com", strings.Repeat("a", 64)}
	for _, n := range ok {
		if _, err := ParseKexInit(buildKexInit(n, "ssh-ed25519")); err != nil {
			t.Errorf("%q rejected: %v", n, err)
		}
	}
	bad := map[string]string{
		"65 characters":  strings.Repeat("a", 65),
		"CR LF":          "x\r\nVerdict:\tPQ-READY",
		"space":          "a b",
		"ESC":            "a\x1bb",
		"TAB":            "a\tb",
		"DEL":            "a\x7fb",
		"NUL":            "a\x00b",
		"non-ASCII":      "caf\xc3\xa9",
		"empty element":  "a,,b",
		"trailing comma": "a,",
	}
	for name, n := range bad {
		if _, err := ParseKexInit(buildKexInit(n, "ssh-ed25519")); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: err %v, want ErrMalformed", name, err)
		}
		if _, err := ParseKexInit(buildKexInit("curve25519-sha256", n)); !errors.Is(err, ErrMalformed) {
			t.Errorf("host key list, %s: err %v, want ErrMalformed", name, err)
		}
	}
}

// A server that identifies as SSH protocol 1.x only is NOT-READY, with an explanation.
func TestSSHProtocol1OnlyServer(t *testing.T) {
	res, err := CheckSSH(replayServer(t, []byte("SSH-1.5-OldSSH_1.2.27\n")), testOpts)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != NotReady || !strings.Contains(res.VerdictReason, "SSH protocol 1") || res.SSH == nil || res.SSH.Banner != "SSH-1.5-OldSSH_1.2.27" {
		t.Errorf("result: %s / %s / %+v", res.Verdict, res.VerdictReason, res.SSH)
	}
}
