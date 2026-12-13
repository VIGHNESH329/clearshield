# Optional Local Self-Signed TLS Certificate Generator (Requires OpenSSL on PATH)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$CertDir = Join-Path $Root "nginx\certs"
New-Item -ItemType Directory -Force -Path $CertDir | Out-Null

openssl req -x509 -nodes -days 365 -newkey rsa:2048 `
  -keyout "$CertDir\localhost.key" `
  -out "$CertDir\localhost.crt" `
  -subj "/CN=localhost/O=ClearShield Local Dev"

Write-Host "Generated self-signed local TLS cert in $CertDir" -ForegroundColor Green
