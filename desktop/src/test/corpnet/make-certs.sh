#!/usr/bin/env bash
# Certificates for the pretend company network (corpnet.py): a company root, and a certificate for
# music.youtube.com it signs, as an HTTPS-inspecting proxy would. Test use only; they expire in 30 days.
#   desktop/src/test/corpnet/make-certs.sh <folder>
set -euo pipefail
# Git Bash on Windows would turn "/CN=…" into a Windows path.
export MSYS_NO_PATHCONV=1
out="${1:?folder}"; mkdir -p "$out"; cd "$out"
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 30 \
  -subj "/CN=Test Company Root CA/O=Test Company" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
openssl req -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -subj "/CN=music.youtube.com"
printf "subjectAltName=DNS:music.youtube.com\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n" > leaf.ext
openssl x509 -req -in leaf.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out leaf.crt -days 30 -extfile leaf.ext
cat leaf.crt ca.crt > fullchain.crt
