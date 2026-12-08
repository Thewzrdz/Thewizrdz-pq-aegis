package check

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// SSH constants. Message number and layout: RFC 4253 sections 6 and 7.1.
const (
	msgKexInit      = 20
	maxPacketLength = 35000 // hard cap here; RFC 4253 section 6.1 is the minimum a receiver must handle
	maxBannerLines  = 64
	// maxBannerLineLen is the longest line, counting CR LF. RFC 4253 section
	// 4.2: "The maximum length of the string is 255 characters, including the
	// Carriage Return and Line Feed." Longer lines are rejected.
	maxBannerLineLen = 255
	// maxIdentLen is the longest identification string without its CR LF.
	maxIdentLen = maxBannerLineLen - 2
	// maxAlgNameLen is the longest algorithm name. RFC 4251 section 6.
	maxAlgNameLen     = 64
	kexInitCookieSize = 16
	clientIdent       = "SSH-2.0-aegis-check"
)

// Hybrid post-quantum key exchange method names. See docs/standards-verified.md.
var hybridKex = map[string]bool{
	"mlkem768x25519-sha256":              true, // RFC 10042
	"mlkem768nistp256-sha256":            true, // RFC 10042
	"mlkem1024nistp384-sha384":           true, // RFC 10042
	"sntrup761x25519-sha512":             true, // RFC 9941
	"sntrup761x25519-sha512@openssh.com": true, // alias named in RFC 9941
}

// IsHybridKex reports whether name is a known post-quantum hybrid SSH key exchange method.
func IsHybridKex(name string) bool { return hybridKex[name] }

// ErrTruncated and ErrMalformed are returned by the packet parser.
// ErrSSHv1Only is returned with the identification string by ReadBanner when
// the server's protoversion is 1.x other than 1.99: it speaks only SSH
// protocol 1 and sends no SSH_MSG_KEXINIT.
var (
	ErrTruncated = errors.New("ssh: truncated packet")
	ErrMalformed = errors.New("ssh: malformed packet")
	ErrSSHv1Only = errors.New("ssh: server speaks only SSH protocol 1.x")
)

// validAlgName reports whether s is an acceptable SSH algorithm or method
// name. RFC 4251 section 6: "all algorithm and method identifiers MUST be
// printable US-ASCII, non-empty strings no longer than 64 characters", and
// names MUST NOT contain a comma, whitespace, control characters (ASCII codes
// 32 or less) or DEL (ASCII 127). Section 5 adds that a name-list element
// MUST NOT contain a comma and MUST be US-ASCII. Bytes outside 0x21 to 0x7e
// (so all non-ASCII bytes) are rejected. The at-sign rules of section 6
// (single at-sign, FQDN after it) are not enforced.
func validAlgName(s string) bool {
	return len(s) <= maxAlgNameLen && validToken(s)
}

// validToken is validAlgName without the length limit. It is used for the
// two language lists, whose entries are language tags (RFC 4251 section 5:
// "A name MUST have a non-zero length, and it MUST NOT contain a comma",
// and names "MUST be in US-ASCII"). Whitespace and control bytes are rejected
// as well, since an RFC 3066 language tag has none.
func validToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x21 || c > 0x7e || c == ',' {
			return false
		}
	}
	return true
}

// KexInit holds the name-lists of an SSH_MSG_KEXINIT packet (RFC 4253 section 7.1).
type KexInit struct {
	KexAlgorithms             []string
	ServerHostKeyAlgorithms   []string
	EncryptionClientToServer  []string
	EncryptionServerToClient  []string
	MACClientToServer         []string
	MACServerToClient         []string
	CompressionClientToServer []string
	CompressionServerToClient []string
	LanguagesClientToServer   []string
	LanguagesServerToClient   []string
	FirstKexPacketFollows     bool
}

// ParseKexInit parses the payload of an SSH_MSG_KEXINIT packet (starting at the message number byte).
func ParseKexInit(payload []byte) (*KexInit, error) {
	if len(payload) < 1 {
		return nil, ErrTruncated
	}
	if payload[0] != msgKexInit {
		return nil, fmt.Errorf("%w: message number %d, want %d (SSH_MSG_KEXINIT)", ErrMalformed, payload[0], msgKexInit)
	}
	p := payload[1:]
	if len(p) < kexInitCookieSize {
		return nil, ErrTruncated
	}
	p = p[kexInitCookieSize:]
	lists := make([][]string, 10)
	for i := range lists {
		if len(p) < 4 {
			return nil, ErrTruncated
		}
		n := binary.BigEndian.Uint32(p)
		p = p[4:]
		if uint64(n) > uint64(len(p)) {
			return nil, ErrTruncated
		}
		raw := string(p[:n])
		p = p[n:]
		if n == 0 {
			lists[i] = []string{}
			continue
		}
		names := strings.Split(raw, ",")
		for _, nm := range names {
			// Lists 0 to 7 hold algorithm names, 8 and 9 language tags.
			if (i < 8 && !validAlgName(nm)) || (i >= 8 && !validToken(nm)) {
				return nil, fmt.Errorf("%w: invalid name in name-list %d (RFC 4251 sections 5 and 6)", ErrMalformed, i)
			}
		}
		lists[i] = names
	}
	if len(p) < 5 {
		return nil, ErrTruncated
	}
	return &KexInit{
		KexAlgorithms:             lists[0],
		ServerHostKeyAlgorithms:   lists[1],
		EncryptionClientToServer:  lists[2],
		EncryptionServerToClient:  lists[3],
		MACClientToServer:         lists[4],
		MACServerToClient:         lists[5],
		CompressionClientToServer: lists[6],
		CompressionServerToClient: lists[7],
		LanguagesClientToServer:   lists[8],
		LanguagesServerToClient:   lists[9],
		FirstKexPacketFollows:     p[0] != 0,
	}, nil
}

// ReadPacket reads one unencrypted SSH binary packet (RFC 4253 section 6) and
// returns its payload. No MAC is expected: packets before key exchange are unencrypted.
func ReadPacket(r io.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, truncErr(err)
	}
	length := binary.BigEndian.Uint32(hdr[:4])
	padLen := uint32(hdr[4])
	if length < 2 || length > maxPacketLength {
		return nil, fmt.Errorf("%w: packet length %d out of range", ErrMalformed, length)
	}
	if padLen < 4 || padLen+1 > length {
		return nil, fmt.Errorf("%w: padding length %d invalid for packet length %d", ErrMalformed, padLen, length)
	}
	body := make([]byte, length-1)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, truncErr(err)
	}
	payload := body[:len(body)-int(padLen)]
	if len(payload) == 0 {
		// RFC 4253 section 6: the payload starts with the message number,
		// so a packet with an empty payload is not a packet. Found by
		// FuzzReadPacket.
		return nil, fmt.Errorf("%w: packet has an empty payload", ErrMalformed)
	}
	return payload, nil
}

func truncErr(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return ErrTruncated
	}
	return err
}

// ReadBanner reads the server's identification string and returns it without
// CR LF. RFC 4253 section 4.2 allows other lines before it; those are
// skipped (at most 64 lines) and never returned.
//
// The string must be SSH-protoversion-softwareversion[ SP comments], at most
// 255 bytes with CR LF, printable US-ASCII only (no control or non-ASCII
// bytes), with protoversion 2.0, or 1.99 (RFC 4253 section 5.1: a server
// that also supports protocol 1 identifies as 1.99, and clients "MUST be able
// to identify this as identical to 2.0"). Other protoversions are malformed,
// except 1.x, which returns the string together with ErrSSHv1Only. A hyphen
// inside softwareversion is accepted although the RFC text excludes the minus
// sign, because real servers send names such as "Cisco-1.25".
func ReadBanner(br *bufio.Reader) (string, error) {
	for i := 0; i < maxBannerLines; i++ {
		line, err := readLine(br)
		if err != nil {
			return "", err
		}
		if strings.HasPrefix(line, "SSH-") {
			return checkIdent(line)
		}
		if i == 0 {
			// The first line of a real SSH server is either a pre-banner
			// line of text or the identification string. A binary or TLS
			// reply is not SSH.
			for _, c := range []byte(line) {
				if c < 0x09 || (c > 0x0d && c < 0x20) || c > 0x7e {
					return "", fmt.Errorf("%w: reply is not text", ErrMalformed)
				}
			}
		}
	}
	return "", fmt.Errorf("%w: no SSH identification string found", ErrMalformed)
}

// checkIdent validates an identification string that starts with "SSH-".
func checkIdent(line string) (string, error) {
	for i := 0; i < len(line); i++ {
		if c := line[i]; c < 0x20 || c > 0x7e {
			return "", fmt.Errorf("%w: identification string has a control or non-ASCII byte", ErrMalformed)
		}
	}
	rest := line[len("SSH-"):]
	proto, rest, ok := strings.Cut(rest, "-")
	if !ok || proto == "" || strings.Contains(proto, " ") {
		return "", fmt.Errorf("%w: identification string has no protoversion", ErrMalformed)
	}
	software, _, _ := strings.Cut(rest, " ")
	if software == "" {
		return "", fmt.Errorf("%w: identification string has no softwareversion", ErrMalformed)
	}
	switch {
	case proto == "2.0" || proto == "1.99":
		return line, nil
	case isSSH1Version(proto):
		return line, fmt.Errorf("%w (protoversion %s)", ErrSSHv1Only, proto)
	}
	return "", fmt.Errorf("%w: unsupported protoversion %q", ErrMalformed, proto)
}

// isSSH1Version reports whether v looks like "1.<digits>".
func isSSH1Version(v string) bool {
	minor, ok := strings.CutPrefix(v, "1.")
	if !ok || minor == "" {
		return false
	}
	for i := 0; i < len(minor); i++ {
		if minor[i] < '0' || minor[i] > '9' {
			return false
		}
	}
	return true
}

// readLine reads one line and removes the LF and one CR before it. A line may
// be at most maxBannerLineLen bytes including CR LF; the CR is optional
// (RFC 4253 section 5), but the string without it is held to maxIdentLen.
func readLine(br *bufio.Reader) (string, error) {
	var sb strings.Builder
	for {
		b, err := br.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) && sb.Len() > 0 {
				return "", ErrTruncated
			}
			return "", truncErr(err)
		}
		if b == '\n' {
			line := strings.TrimSuffix(sb.String(), "\r")
			if len(line) > maxIdentLen {
				return "", fmt.Errorf("%w: line too long", ErrMalformed)
			}
			return line, nil
		}
		if sb.Len() >= maxBannerLineLen-1 {
			return "", fmt.Errorf("%w: line too long", ErrMalformed)
		}
		sb.WriteByte(b)
	}
}

// HostKeyClass labels each offered host key algorithm.
type HostKeyAlgorithm struct {
	Name           string `json:"name"`
	Classification string `json:"classification"`
}

// SSHDetails holds what the server offered. These are offers, not the
// algorithms that would be negotiated with any particular client.
type SSHDetails struct {
	Banner               string             `json:"banner"`
	KexAlgorithms        []string           `json:"kex_algorithms"`
	HostKeyAlgorithms    []HostKeyAlgorithm `json:"host_key_algorithms"`
	HybridKexOffered     bool               `json:"hybrid_kex_offered"`
	HybridKexAlgorithms  []string           `json:"hybrid_kex_algorithms"`
	OfferedNotNegotiated bool               `json:"offered_not_negotiated"`
}

// ClassifyHostKey labels an SSH host key algorithm name. Names are matched
// against the classical families in RFC 4253, 5656, 8332 and 8709 and
// OpenSSH's certificate and security-key variants. No post-quantum host key
// algorithm name has been verified, so none is ever labelled post-quantum;
// names outside the known classical families are "unknown".
func ClassifyHostKey(name string) string {
	base := strings.TrimSuffix(strings.TrimSuffix(name, "-cert-v01@openssh.com"), "@openssh.com")
	switch {
	case base == "ssh-rsa", base == "rsa-sha2-256", base == "rsa-sha2-512",
		base == "ssh-dss", base == "ssh-ed25519", base == "ssh-ed448",
		strings.HasPrefix(base, "ecdsa-sha2-"),
		strings.HasPrefix(base, "sk-ssh-ed25519"), strings.HasPrefix(base, "sk-ecdsa-sha2-"),
		strings.HasPrefix(name, "x509v3-"):
		return ClassClassical
	}
	return ClassUnknown
}

// CheckSSH reads the server's identification string and SSH_MSG_KEXINIT,
// then closes. It does not authenticate or send a key exchange.
func CheckSSH(t Target, opts Options) (*Result, error) {
	timeout := opts.timeout()
	fail := func(ce *CheckError) (*Result, error) { return notChecked(t, "ssh", opts, ce), ce }

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if isInvalidName(t.Host) {
		return fail(classify(t.String(), timeout, invalidNameError(t.Host)))
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", t.String())
	if err != nil {
		return fail(classify(t.String(), timeout, err))
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if _, err := io.WriteString(conn, clientIdent+"\r\n"); err != nil {
		return fail(classify(t.String(), timeout, err))
	}
	br := bufio.NewReader(conn)
	banner, err := ReadBanner(br)
	if errors.Is(err, ErrSSHv1Only) {
		return sshV1Result(t, opts, banner), nil
	}
	if err != nil {
		return fail(sshReadErr(t, timeout, err))
	}
	payload, err := ReadPacket(br)
	if err != nil {
		return fail(sshReadErr(t, timeout, err))
	}
	ki, err := ParseKexInit(payload)
	if err != nil {
		return fail(sshReadErr(t, timeout, err))
	}

	det := &SSHDetails{
		Banner:               banner,
		KexAlgorithms:        ki.KexAlgorithms,
		HybridKexAlgorithms:  []string{},
		OfferedNotNegotiated: true,
	}
	for _, k := range ki.KexAlgorithms {
		if IsHybridKex(k) {
			det.HybridKexAlgorithms = append(det.HybridKexAlgorithms, k)
		}
	}
	det.HybridKexOffered = len(det.HybridKexAlgorithms) > 0
	allClassical := true
	for _, h := range ki.ServerHostKeyAlgorithms {
		c := ClassifyHostKey(h)
		if c != ClassClassical {
			allClassical = false
		}
		det.HostKeyAlgorithms = append(det.HostKeyAlgorithms, HostKeyAlgorithm{Name: h, Classification: c})
	}
	if det.HostKeyAlgorithms == nil {
		det.HostKeyAlgorithms = []HostKeyAlgorithm{}
	}

	res := &Result{
		SchemaVersion: SchemaVersion,
		Target:        t,
		Protocol:      "ssh",
		CheckedAt:     opts.now().UTC(),
		Notes:         []string{"SSH results are what the server OFFERS in its key exchange init packet, not what was negotiated with any client."},
		SSH:           det,
	}
	switch {
	case !det.HybridKexOffered:
		res.Verdict = NotReady
		res.VerdictReason = "the server offers no post-quantum hybrid key exchange"
	default:
		res.Verdict = Partial
		res.VerdictReason = "the server offers a post-quantum hybrid key exchange (" + strings.Join(det.HybridKexAlgorithms, ", ") + "); host keys are classical"
		if !allClassical {
			res.VerdictReason = "the server offers a post-quantum hybrid key exchange (" + strings.Join(det.HybridKexAlgorithms, ", ") + "); host key algorithms are classical or not identified, none is counted as post-quantum"
		}
	}
	return res, nil
}

// sshV1Result is the result for a server that identifies as SSH protocol 1.x
// only. It sends no SSH_MSG_KEXINIT, so nothing is offered, and a protocol 1
// server cannot offer a post-quantum hybrid key exchange.
func sshV1Result(t Target, opts Options, banner string) *Result {
	return &Result{
		SchemaVersion: SchemaVersion,
		Target:        t,
		Protocol:      "ssh",
		CheckedAt:     opts.now().UTC(),
		Verdict:       NotReady,
		VerdictReason: "the server speaks only SSH protocol 1.x, which has no post-quantum key exchange",
		Notes:         []string{"SSH results are what the server OFFERS in its key exchange init packet, not what was negotiated with any client. This server sent none, because it speaks only SSH protocol 1.x."},
		SSH: &SSHDetails{
			Banner:               banner,
			KexAlgorithms:        []string{},
			HostKeyAlgorithms:    []HostKeyAlgorithm{},
			HybridKexAlgorithms:  []string{},
			OfferedNotNegotiated: true,
		},
	}
}

func sshReadErr(t Target, timeout time.Duration, err error) *CheckError {
	if errors.Is(err, ErrTruncated) || errors.Is(err, ErrMalformed) {
		return &CheckError{
			Kind: KindNotService, Target: t.String(),
			Message: fmt.Sprintf("%s did not send a valid SSH identification string and key exchange init (%s)", t, oneLine(err.Error())),
			Err:     err,
		}
	}
	return classify(t.String(), timeout, err)
}
