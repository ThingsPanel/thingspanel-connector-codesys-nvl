# Verified tests — 2026-12-27

Go 1.25.5 Linux amd64, SDK v1.1.0; `go test -p=2 -count=1 -v ./...` succeeded including fixed NVL frame vector, rejection of invalid header fields, loopback UDP cyclic receive, binding/token lifecycle and HTTP health/form. `go build -p=2 -buildvcs=false .` also succeeded. This is bounded NVL UDP (single, packed, no ACK/checksum) and does not implement the proprietary CODESYS runtime TCP11740 protocol. No physical device, platform installation, signed release or Docker build. Native runtime remains an unresolved separate task.
