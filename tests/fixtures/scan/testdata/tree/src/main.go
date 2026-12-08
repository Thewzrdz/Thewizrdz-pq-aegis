package main

import (
	"crypto/aes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
)

// Test fixture for aegis scan. Not built: the directory is named testdata.
func main() {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	_ = k
	_, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, _, _ = ed25519.GenerateKey(rand.Reader)
	_, _ = aes.NewCipher(nil)
	_ = md5.New()
	_ = sha1.New()
	_ = sha256.New()
	_, _ = mlkem.GenerateKey768()
	_ = tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
}
