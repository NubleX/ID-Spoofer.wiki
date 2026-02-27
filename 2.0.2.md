Welcome to the ID-Spoofer wiki!

Current state:

# ID-Spoofer v2.0.2: macOS Persona + Protocol Encapsulation

## Context

v2.0.0 shipped with a single persona (Windows 10/11). Two features are needed:

1. **macOS/iOS persona** — project an Apple device identity at the wire level (TTL, TCP options, DHCP, mDNS) from a Linux host. Different from Phase 4 (running on macOS); this is about *appearing as* macOS.
2. **Protocol encapsulation** — add tunnel options (WireGuard, Tor, I2P, Shadowsocks, etc.) to the TUI and CLI, wrapping existing system binaries.

Branch: `dev.2.0.2` off current `dev`.

---

## Part 1: Generalize Persona + Add macOS/iOS

### 1A. Extend `Persona` struct — `internal/netident/netident.go`

Add fields to support multiple OS profiles:

```go
type PersonaType string

const (
    PersonaWindows PersonaType = "windows"
    PersonaMacOS   PersonaType = "macos"
    PersonaiOS     PersonaType = "ios"
)

type Persona struct {
    Type             PersonaType
    Hostname         string
    TTL              int
    TCPTimestamps    int    // 0=disabled (Windows), 1=enabled (macOS/iOS)
    TCPWindowScaling int
    TCPSACK          int
    TCPECN           int
    TCPRFC1337       int
    MSS              int
    WScale           int    // explicit scale factor: 8 (Win), 8 (macOS), 16 (iOS)
    RmemDefault      int
    RmemMax          int
    WmemDefault      int
    WmemMax          int
    DHCPVendorClass  string // "MSFT 5.0" for Windows, "" for macOS
    SuppressMDNS     bool   // true for Windows, false for macOS
}
```

Add factory functions:

```go
func MacOSPersona(hostname string) Persona   // TTL=64, timestamps=1, wscale=8, no vendor class
func iOSPersona(hostname string) Persona     // TTL=64, timestamps=1, wscale=16, no vendor class
```

**macOS p0f target:** `*:64:0:*:65535,8:mss,nop,ws,nop,nop,ts,sok,eol+1:df,id+:0`
**iOS difference:** window scale factor 16 instead of 8.

### 1B. macOS hostname generator — `internal/hostname/generate.go`

Add `GenerateRandomMacOS()` and `GenerateRandomiOS()`:

```go
// macOS: "MacBook-Pro", "Admins-MacBook-Air", "iMac", etc.
var macPrefixes = []string{"MacBook-Pro", "MacBook-Air", "iMac", "Mac-mini", "Mac-Studio"}

// iOS: "iPhone", "iPad", etc.
var iosPrefixes = []string{"iPhone", "iPad", "iPod-touch"}
```

### 1C. Parameterize packet rewriter — `internal/netident/pktrewrite_linux.go`

Current `rewriteSYNPacket()` hardcodes `windowsTCPOptions(1460, 8)`. Must become persona-aware.

**Key change:** macOS includes TCP Timestamps in SYN. We must:
1. Parse existing timestamp values from the original packet (TSval, TSecr)
2. Build options in macOS order: `MSS, NOP, WScale, NOP, NOP, Timestamps, SACKPermitted`

```go
func macosTCPOptions(mss uint16, wscale uint8, tsVal, tsEcr uint32) []byte {
    // MSS(4) + NOP(1) + WScale(3) + NOP(1) + NOP(1) + Timestamp(10) + SACK(2) + EOL+pad
}
```

The NFQUEUE rewriter needs access to the active persona type. Options:
- Store `PersonaType` in a package-level variable set by `Apply()`
- Pass it to `NFQueueRewriter` constructor

**Chosen:** Add `personaType PersonaType` field to `linuxSpoofer` and pass it through to the rewriter via a package-level `activePersonaType` variable (simplest; rewriter runs in a goroutine).

### 1D. Rename iptables chain — `internal/netident/iptables_linux.go`

`IDSPOOF_WINEMU` → `IDSPOOF_NETEMU` (generic). Also handle cleanup of the old chain name on restore for backward compat.

### 1E. Conditional DHCP — `internal/netident/dhcp_linux.go`

- `dropinName`: rename from `90-idspoof-windows.conf` → `90-idspoof-persona.conf`
- If `p.DHCPVendorClass == ""` (macOS), skip vendor class hook but still set hostname
- macOS DHCP marker: `# BEGIN ID-Spoofer macOS persona` vs Windows marker
- Hostname-only config for NM dropin (no vendor class for macOS)

### 1F. Conditional mDNS — `internal/netident/mdns_linux.go`

- If `p.SuppressMDNS` is true (Windows): suppress Avahi (current behavior)
- If false (macOS): leave Avahi running. Optionally configure it with Apple-typical service names (future enhancement).

### 1G. Orchestrator changes — `internal/spoofer/spoofer.go`

- `applyNetIdent()` currently hardcodes `netident.WindowsPersona(dhcpHostname)`. Must select persona based on options.
- Add `PersonaType` field to `Options`:

```go
type Options struct {
    MAC          bool
    NetIdent     bool
    PersonaType  netident.PersonaType  // "windows" | "macos" | "ios"
    SysInfo      bool
    Tunnel       string   // tunnel protocol name (Part 2)
    DryRun       bool
    Quiet        bool
}
```

- `applyNetIdent()` switches on `opts.PersonaType` to call `WindowsPersona()`, `MacOSPersona()`, or `iOSPersona()`
- Hostname generation dispatches to the right generator

### 1H. CLI changes — `cmd/idspoof/apply.go`

Add `--persona` flag:

```
--persona windows|macos|ios   Network persona to project (default: windows)
```

### 1I. TUI changes — `cmd/idspoof/tui.go`

Replace the single "Windows Network Persona" checkbox with a persona selector. Three approaches:

**Chosen:** Replace with multiple mutually exclusive persona items. When one is checked, the others uncheck (radio behavior). Add to `tuiItems`:

```go
{label: "Windows 10/11 Persona",  opKey: "persona-windows", ...}
{label: "macOS Persona",          opKey: "persona-macos", ...}
{label: "iOS Persona",            opKey: "persona-ios", ...}
```

Add descriptions for each explaining the wire-level differences.

Update the `A` (apply) handler to map the selected persona to `opts.PersonaType`.

### 1J. State management

Save `PERSONA_TYPE=windows|macos|ios` to state file so `restore` knows which cleanup path to take (e.g., whether to restart Avahi).

---

## Part 2: Protocol Encapsulation (Tunnels)

### 2A. New package — `internal/tunnel/`

```go
// tunnel.go
type Status struct {
    Running  bool
    Protocol string
    Endpoint string  // e.g., "tor://127.0.0.1:9050", "wg://10.0.0.1"
    Details  string
}

type Tunnel interface {
    Name() string
    Available() bool           // checks if required binary exists
    Start(cfg map[string]string) error
    Stop() error
    Status() Status
}
```

### 2B. Implementations — one file per protocol (ALL in v2.0.2)

| File | Protocol | Wraps | Transparent Mode | SOCKS Mode |
|------|----------|-------|------------------|------------|
| `tor.go` | Tor | `tor` binary | iptables redirect TCP→TransPort 9040, DNS→5353 | SOCKS5 on 127.0.0.1:9050 |
| `wireguard.go` | WireGuard | `wg-quick` | Interface up, default route via wg0 | N/A (WireGuard is always transparent) |
| `wireguard_lwo.go` | LWO | `wg` + obfs headers | Same as WireGuard + obfuscation layer | N/A |
| `i2p.go` | I2P/PurpleI2P | `i2pd` | iptables redirect via i2pd outproxy | SOCKS5 on 127.0.0.1:4447, HTTP on :4444 |
| `shadowsocks.go` | Shadowsocks | `sslocal` | iptables REDIRECT + `sslocal` redir mode | SOCKS5 on 127.0.0.1:1080 |
| `quic.go` | QUIC tunnel | `hysteria2` | iptables redirect via hysteria tproxy | SOCKS5 on 127.0.0.1:1080 |
| `combo.go` | Tor-over-VPN | Combined | Start WG first → route Tor through it | Tor SOCKS via VPN |
| `combo.go` | VPN-over-Tor | Combined | Start Tor first → route WG through Tor SOCKS | WG via Tor |

**Tunnel mode flag:** `--tunnel-mode transparent|socks` (default: `transparent`)
- Transparent: all system traffic goes through the tunnel (iptables nat REDIRECT/DNAT)
- SOCKS: local SOCKS5 proxy exposed, user configures apps manually

Each implementation follows the same pattern:
1. `Available()` — `exec.LookPath(binary)`
2. `Start(cfg, mode)` — write temp config, start process, set up iptables rules (if transparent)
3. `Stop()` — kill process, remove iptables rules, clean temp files
4. `Status()` — check if process is running, report mode + listen address

### 2C. Tunnel manager — `internal/tunnel/manager.go`

```go
type Mode string
const (
    ModeTransparent Mode = "transparent"
    ModeSocks       Mode = "socks"
)

type Manager struct {
    active Tunnel
    mode   Mode
    state  state.Manager
}

func (m *Manager) Start(name string, mode Mode, cfg map[string]string) error
func (m *Manager) Stop() error
func (m *Manager) Status() Status
func (m *Manager) Available() map[string]bool  // which binaries exist
```

Only one tunnel active at a time. Manager handles cleanup on restore.
When mode=transparent, Manager sets up iptables nat rules to redirect traffic.
When mode=socks, Manager only starts the process and reports the SOCKS listen address.

### 2D. Orchestrator integration — `internal/spoofer/spoofer.go`

- Add `Tunnel string` to `Options`
- Add `applyTunnel()` and `restoreTunnel()` methods
- Tunnel runs AFTER persona (identity should be set before traffic starts)

### 2E. CLI changes — `cmd/idspoof/apply.go`

```
--tunnel tor|wireguard|i2p|shadowsocks|quic|lwo|tor-over-vpn|vpn-over-tor
--tunnel-mode transparent|socks   Tunnel routing mode (default: transparent)
--tunnel-config PATH              Config file for tunnel (WireGuard conf, Shadowsocks json, etc.)
```

### 2F. TUI changes — `cmd/idspoof/tui.go`

Add a "Traffic Encapsulation" section below the identity section. Radio-style selection (one tunnel at a time, or none):

```
Select Operations              Description
──────────────────────────── ──────────────────────────────────────────
[✓] MAC Address Spoofing       ...
[✓] macOS Persona              ...
[ ] System Info Display         ...

Traffic Encapsulation
──────────────────────────── ──────────────────────────────────────────
[ ] Tor                         ...
[ ] WireGuard                   ...
[ ] I2P / PurpleI2P            ...
[ ] Shadowsocks                ...
[ ] QUIC Tunnel                ...
[ ] Tor over VPN               ...
[ ] VPN over Tor               ...
```

Each item gets an educational description explaining:
- What the protocol does
- Privacy/anonymity properties
- What system binary is required
- Whether it's available on this system (dynamic check)

---

## Critical Files

| File | Change |
|------|--------|
| `internal/netident/netident.go` | Add `PersonaType`, `WScale`, `SuppressMDNS` fields; add `MacOSPersona()`, `iOSPersona()` factories |
| `internal/netident/pktrewrite_linux.go` | Add `macosTCPOptions()`, make `rewriteSYNPacket` persona-aware; parse existing timestamps |
| `internal/netident/iptables_linux.go` | Rename chain `IDSPOOF_WINEMU` → `IDSPOOF_NETEMU` |
| `internal/netident/dhcp_linux.go` | Conditional vendor class; rename dropin; macOS hostname support |
| `internal/netident/mdns_linux.go` | Conditional suppression based on `p.SuppressMDNS` |
| `internal/netident/netident_linux.go` | Store active persona type for rewriter |
| `internal/netident/sysctl_linux.go` | No structural changes — Persona values drive it already |
| `internal/hostname/generate.go` | Add `GenerateRandomMacOS()`, `GenerateRandomiOS()` |
| `internal/spoofer/types.go` | Add `PersonaType` and `Tunnel` to `Options` |
| `internal/spoofer/spoofer.go` | Persona selection in `applyNetIdent()`; add tunnel apply/restore |
| `internal/tunnel/tunnel.go` | **New** — Tunnel interface + Status type |
| `internal/tunnel/manager.go` | **New** — single-active tunnel manager |
| `internal/tunnel/tor.go` | **New** — Tor transparent proxy |
| `internal/tunnel/wireguard.go` | **New** — WireGuard wrapper |
| `internal/tunnel/i2p.go` | **New** — I2P/PurpleI2P wrapper |
| `internal/tunnel/shadowsocks.go` | **New** — Shadowsocks wrapper |
| `internal/tunnel/quic.go` | **New** — QUIC tunnel wrapper |
| `internal/tunnel/combo.go` | **New** — Tor-over-VPN, VPN-over-Tor |
| `cmd/idspoof/apply.go` | Add `--persona` and `--tunnel` flags |
| `cmd/idspoof/tui.go` | Persona radio selection + tunnel section |
| `cmd/idspoof/menu.go` | No changes |
| `README.md` | Document new personas and tunnel options |

---

## Build Order

1. **Branch**: Create `dev.2.0.2` from `dev`
2. **Persona generalization** (Part 1A–1F) — extend structs, parameterize subsystems
3. **macOS packet rewriter** (Part 1C) — most complex change, needs careful testing
4. **Hostname generators** (Part 1B)
5. **Orchestrator + CLI** (Part 1G–1H)
6. **TUI persona selector** (Part 1I)
7. **Tunnel interface + manager** (Part 2A–2C)
8. **Tunnel implementations** (Part 2B) — Tor first, then WireGuard, then others
9. **Tunnel orchestration + CLI + TUI** (Part 2D–2F)
10. **README + testing**

---

## Verification

```bash
export PATH="$HOME/.go/bin:$PATH" && cd idspoof

# Tests pass
go test -race ./...

# Cross-compile (ensures no Linux-only code in shared files)
make build-all

# macOS persona via CLI
sudo ./bin/idspoof apply --persona macos --dry-run
sudo ./bin/idspoof apply --persona ios --dry-run

# Windows persona still works
sudo ./bin/idspoof apply --persona windows --dry-run
sudo ./bin/idspoof apply --dry-run   # default=windows

# TUI shows persona options + tunnel section
sudo ./bin/idspoof menu

# Tunnel availability check
sudo ./bin/idspoof apply --tunnel tor --dry-run

# Verify macOS p0f signature after apply
sudo tcpdump -i any -nn 'tcp[tcpflags] & tcp-syn != 0' -X
# Expected: TTL=64, TCP options = MSS,NOP,WS,NOP,NOP,TS,SOK
```
