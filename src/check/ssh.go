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
	msgKexInit        = 20
	maxPacketLength   = 35000 // RFC 4253 section 6.1: implementations must handle at least this
	maxBannerLines    = 64
	maxBannerLineLen  = 255 // RFC 4253 section 4.2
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
var (
	ErrTruncated = errors.New("ssh: truncated packet")
	ErrMalformed = errors.New("ssh: malformed packet")
)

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
			if nm == "" || strings.ContainsAny(nm, " \x00") {
				return nil, fmt.Errorf("%w: bad algorithm name in name-list %d", ErrMalformed, i)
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
	return body[:len(body)-int(padLen)], nil
}

func truncErr(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return ErrTruncated
	}
	return err
}

// ReadBanner reads the server's identification string. RFC 4253 section 4.2
// allows other lines before it; those are skipped.
func ReadBanner(br *bufio.Reader) (string, error) {
	for i := 0; i < maxBannerLines; i++ {
		line, err := readLine(br)
		if err != nil {
			return "", err
		}
		if strings.HasPrefix(line, "SSH-") {
			return line, nil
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

func readLine(br *bufio.Reader) (string, error) {
	var sb strings.Builder
	for sb.Len() <= maxBannerLineLen+2 {
		b, err := br.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) && sb.Len() > 0 {
				return "", ErrTruncated
			}
			return "", truncErr(err)
		}
		if b == '\n' {
			return strings.TrimRight(sb.String(), "\r"), nil
		}
		sb.WriteByte(b)
	}
	return "", fmt.Errorf("%w: line too long", ErrMalformed)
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
