#!/bin/sh
# Test fixture for aegis scan.
openssl req -x509 -newkey rsa:3072 -nodes -keyout k.pem -out c.pem
ssh-keygen -t ed25519 -f id
