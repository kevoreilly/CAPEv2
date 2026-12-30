# CAPE Agent (Go Implementation)

Standalone Go implementation of the CAPE Sandbox Guest Agent (`v0.28`), drop-in compatible with `agent/agent.py` on Windows and Linux with zero external Go dependencies.

## Build Instructions

### Prerequisites
- Go 1.27+

### Windows (x64 — Recommended)
Use `-H=windowsgui` so the agent runs without spawning a console window (equivalent to `agent.pyw`, preventing interference with `human.py`):

```bash
GOOS=windows GOARCH=amd64 go build -ldflags="-s -w -H=windowsgui" -trimpath -o agent.exe .
```

### Windows (x86)
```bash
GOOS=windows GOARCH=386 go build -ldflags="-s -w -H=windowsgui" -trimpath -o agent.exe .
```

### Linux (x64)
```bash
GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -trimpath -o agent .
```

### Build Flags
- `-s`: Strip symbol table.
- `-w`: Strip DWARF debug info.
- `-H=windowsgui`: Windows GUI subsystem (no console window).
- `-trimpath`: Strip local filesystem paths from the binary.

## Usage

Supports both flag syntax and `agent.py`-compatible positional `[host] [port]` arguments:

```bash
# Default 0.0.0.0:8000
./agent
./agent 0.0.0.0 8000 -v

# Explicit flags
./agent -host 0.0.0.0 -port 8000 -python /usr/bin/python3
agent.exe -host 0.0.0.0 -port 8000 -python "C:\Python314\python.exe"
```

### Flags
| Flag | Default | Description |
|---|---|---|
| `-host` | `0.0.0.0` | Listen address |
| `-port` | `8000` | Listen port |
| `-v`, `--verbose` | `false` | Log to stdout/stderr instead of capturing in `/logs` |
| `-python` | auto | Explicit Python >= 3.6 interpreter path (also reads `CAPE_PYTHON`) |
| `-auth` | `""` | Optional `Authorization: Bearer <token>` for non-loopback requests |
| `-enable-update` | `false` | Opt-in `/update` binary self-replacement endpoint |

The per-task token the host sends as `X-CAPE-Auth-Token` at `/pinning` is kept in agent memory only; once set, `POST /status` requires it.

## Python Analyzer Execution (`/execpy`)
- Automatically discovers Python >= 3.6 (`-python`, `CAPE_PYTHON`, `PATH`, PEP 514 Windows registry, common install directories).
- Unwraps launcher shims (`py.exe`, WindowsApps PEP 773 shims) via `sys.executable` probing and rejects non-functional Microsoft Store stubs.
- Spawns the concrete Python binary directly as a child process with `CREATE_NO_WINDOW` on Windows, preserving direct parent-child `PPID` hiding for `capemon` and `zer0m0n`.

## Testing

```bash
# Go unit & race tests
go test -race -v ./...

# Cross-compile verification
GOOS=windows GOARCH=amd64 go vet ./...
GOOS=windows GOARCH=386 go vet ./...

# Python cross-agent contract suite (from repo root)
CAPE_AGENT_BIN=./agent/go/agent pytest agent/test_agent.py -k TestAgent -v
```
