# SSH fixtures

Each file holds the bytes an SSH server sends before key exchange: the identification line (CRLF terminated) followed by one unencrypted SSH_MSG_KEXINIT binary packet (RFC 4253 section 6 and 7.1). Tests replay them from a loopback listener.

| File | Origin |
|---|---|
| `github.bin` | Recorded from github.com:22 on 2026-12-04 with a plain TCP client that sent `SSH-2.0-aegis-check` and read the server's banner and first packet. Offers `mlkem768x25519-sha256` and the `sntrup761x25519-sha512` names. |
| `gitlab.bin` | Recorded the same way from gitlab.com:22 on 2026-12-04. Offers `mlkem768x25519-sha256`. |
| `github-no-hybrid-derived.bin` | NOT a recording. Derived from `github.bin` by removing every `mlkem*` and `sntrup*` name from the key exchange list and rewriting the packet length and padding. All three public hosts tried offered a hybrid method, so a recorded non-hybrid server was not available. |

The contents are public server offers: no keys, no secrets. Server banners and algorithm lists can change.
