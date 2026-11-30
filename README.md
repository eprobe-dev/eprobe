# eprobe: Open-Source On-Demand Linux Incident & Kernel Diagnostic Tool

<p align="center">
  <a href="https://github.com/eprobe-dev/eprobe/releases/latest"><img src="https://img.shields.io/github/v/release/eprobe-dev/eprobe?style=for-the-badge&logo=github&label=Release&color=blue" alt="Release" /></a>
  <img src="https://img.shields.io/badge/Linux-Kernel%205.8--7.0%2B%20CO--RE-orange?style=for-the-badge&logo=linux&logoColor=white" alt="Kernel" />
  <img src="https://img.shields.io/badge/Binary-%3C25MB%20Static-purple?style=for-the-badge" alt="Binary Size" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-blue?style=for-the-badge" alt="License" /></a>
</p>

<p align="center">
  <b>Collect</b> kernel, application, and security signals on demand (no installation or 24/7 daemon required).<br />
  <b>Analyze</b> live telemetry locally in the terminal TUI or online in the <code>eprobe.io</code> Web Console.<br />
  <b>Export</b> a single-file sanitized <b>AI Report (<code>.md</code>)</b> (IPs &amp; secrets masked in-browser) for <b>Claude, ChatGPT, Gemini &amp; Ollama</b>.
</p>

<p align="center">
  <a href="https://github.com/eprobe-dev/eprobe/releases"><b>📦 GitHub Releases</b></a> &nbsp;•&nbsp;
  <a href="https://github.com/eprobe-dev/eprobe-modules"><b>🧩 eBPF Probe Sources (Dual MIT/GPL)</b></a> &nbsp;•&nbsp;
  <a href="#-live-demo-the-3-am-ghost-latency-checkout-outage"><b>🎬 Live Demo</b></a> &nbsp;•&nbsp;
  <a href="#-benchmarks-eprobe-vs-strace"><b>📊 Benchmarks</b></a> &nbsp;•&nbsp;
  <a href="#-quick-start"><b>⚡ Quick Start</b></a> &nbsp;•&nbsp;
  <a href="#-tactical-incident-recipes"><b>🚨 Incident Recipes</b></a> &nbsp;•&nbsp;
  <a href="#-tui-navigation--shortcuts"><b>⌨️ Keybindings</b></a> &nbsp;•&nbsp;
  <a href="#-diagnostic-modules-catalog"><b>📁 Module Catalog</b></a>
</p>

---

## 🎬 Live Demo: The 3 AM Ghost Latency Checkout Outage

> **Scenario:** CPU is 4%, app logs say `200 OK`, and checkout p99 just spiked to 480ms. Watch `strace` crush live throughput vs. `eprobe` isolating both kernel bugs in 15 seconds with zero RPS drop.

https://github.com/user-attachments/assets/27d4558a-a7f1-4c06-adf9-fbc0d1e96b3f

---

## ⚡ Quick Start

### 1. Download & Install (Single Static Binary, &lt;25MB)

Choose your preferred installation method:

```bash
# ⚡ Method A: Instant Shell Installer (Recommended)
curl -sSL https://get.eprobe.io | sh

# ⚡ Method B: Direct Binary Download (GitHub Releases)
curl -sSL https://github.com/eprobe-dev/eprobe/releases/latest/download/eprobe-linux-amd64 -o eprobe
chmod +x eprobe
sudo mv eprobe /usr/local/bin/

# Verify installation
eprobe version
```

> **Fast 1-Liner (Local execution without PATH install)**:
> ```bash
> curl -sSL https://github.com/eprobe-dev/eprobe/releases/latest/download/eprobe-linux-amd64 -o eprobe && chmod +x eprobe
> sudo ./eprobe run app/docker-monitor
> ```
> 
> *Need a pinned version? Use the tagged release syntax:*
> `curl -sSL https://github.com/eprobe-dev/eprobe/releases/download/v0.0.89/eprobe-v0.0.89-linux-amd64 -o eprobe`

### 2. Triage Your First Incident (Instant Run)

Launch interactive container diagnostics with live resource leaderboards:

```bash
sudo eprobe run app/docker-monitor
```

> [!NOTE]
> `eprobe` automatically downloads and verifies Ed25519-signed eBPF bytecode packages on demand from the registry (`https://api.eprobe.io`). Want to audit and run self-compiled probe bytecode completely offline without touching `api.eprobe.io`? Compile from [`eprobe-dev/eprobe-modules`](https://github.com/eprobe-dev/eprobe-modules) via `make build-unsigned` and run:
> ```bash
> sudo eprobe run --module-file ./dist/perf-stall-tracer.epm
> ```

---

## 🎯 Why eprobe?

Standard observability stacks alert that a service is slow or failing, while legacy host tools (`top`, `strace`, `tcpdump`) fragment investigation or stall production threads under `ptrace`. **eprobe** runs read-only CO-RE eBPF probes on demand without leaving background daemons behind:

| Capability | How eprobe Works |
| :--- | :--- |
| ⚡ **On-Demand Single Binary** | Statically compiled `&lt;25MB` binary for Linux 5.8+ CO-RE (no `clang`, `llvm`, or kernel headers required on target hosts). Attaches without `ptrace` pauses and detaches cleanly on `Ctrl+C` or `q`. |
| 🖥️ **Local TUI or Live Web Console** | Correlates CPU/locks, failing syscalls, disk I/O, TLS/HTTP traffic, Docker/MySQL metrics, and exec audit in the terminal Bubbletea TUI or online in the `eprobe.io` Web Console. |
| 🤖 **Client-Side Sanitized AI Report (`.md`)** | Generates a single-file Markdown report in-browser with automatic masking of IPs, Bearer tokens, passwords, and SQL literals—zero server storage, ready for **Claude, ChatGPT, Gemini, or local Ollama**. |

### 📸 Interactive Terminal Console in Action

| **Mutex & Futex Lock Contention (`perf/stall-tracer`)** | **Zero-Cert Plaintext HTTPS Inspection (`app/universal-tls-sniffer`)** |
| :---: | :---: |
| <img src="img/perf-stall-tracer.jpg" alt="eprobe perf/stall-tracer Mutex and Futex Lock Contention TUI" width="100%" /> | <img src="img/universal-tls-sniffer.jpg" alt="eprobe app/universal-tls-sniffer Live Decrypted TLS Traffic TUI" width="100%" /> |

<p align="center">
  <em>Interactive multi-page Bubbletea TUI running live on Linux 7.0: isolating microsecond futex lock contention victims &amp; latency histograms (left) and OpenSSL uprobe-decrypted HTTPS API endpoints &amp; traffic streams without TLS proxy certificates (right).</em>
</p>

---

## 📊 Benchmarks: `eprobe` vs. `strace`

Measured on a **2-vCPU KVM VM** (`Rocky Linux 10.3`, kernel `6.12.0-264.16.1.el10_3.x86_64`) against a Go HTTP microservice performing `stat`/`open`/`read`/`close` per request (`c=32`, `15s` measured window after `2s` warmup):

| Metric | Baseline | `strace -f -T -e trace=network,file -o /dev/null` | `eprobe perf/stall-tracer` | `eprobe sys/syscall-xray` (`-output json`) |
| :--- | ---: | ---: | ---: | ---: |
| **Throughput (RPS)** | **66,269** | **4,806** (`-92.75%`, `13.8x` slower) | **64,372** (`-2.86%`, **`13.4x` > `strace`**) | **39,747** (**`8.27x` > `strace`**) |
| **p95 Latency** | 1.40 ms | **41.05 ms** (`29.4x`) | **1.42 ms** (`1.02x`) | **1.91 ms** (`1.37x`) |
| **p99 Latency** | 2.69 ms | **56.41 ms** (`20.9x`) | **2.72 ms** (`1.01x`) | **2.96 ms** (`1.10x`, **`19.1x` < `strace`**) |
| **Target CPU (`% 1 core`)** | 81.93% | 37.72% (stalled on ptrace) | 81.95% | 79.52% |
| **Tracer CPU (`% 1 core`)** | 0.00% | **31.59%** | **0.00%** | 27.57% |

> **Notes:**
> - In Run C (`sys/syscall-xray`), Go's `epoll_ctl` on regular files returns `EPERM` on every request, causing `eprobe` to serialize **676,666 JSON event lines** over 15s (accounting for the userspace tracer CPU) while still keeping `p99` tail latency under `3 ms`.
> - All **8/8** `.epm` modules passed live kernel verifier load and clean detach on kernel `6.12.0-264.16.1.el10_3.x86_64`.

---

## 🚨 Tactical Incident Recipes

Run tactical diagnostics during live incidents with zero setup:

### ⏱️ Kernel Off-CPU Stalls & Storage Mutex Contention (`perf/stall-tracer`)
Diagnose unexplained thread freezes, D-state disk sleep, and futex rwlock contention:
```bash
# Launch interactive TUI with default 20ms stall threshold
sudo eprobe run perf/stall-tracer

# Isolate stalls for a specific process PID during an active incident
sudo eprobe run perf/stall-tracer --pid 4092

# Filter exclusively for D-state (uninterruptible disk/storage sleep)
sudo eprobe run perf/stall-tracer --stall-type 1
```

### 🔍 Production-Safe Syscall Failure & Latency X-Ray (`sys/syscall-xray`)
Replace `strace -p <PID>` and `strace -c -T` in production without ptrace pauses:
```bash
# Capture ENOENT/EACCES/ECONNREFUSED failures & >10ms syscalls for a PID
sudo eprobe run sys/syscall-xray --pid 4092

# Stream exclusively failed syscalls as NDJSON
sudo eprobe run sys/syscall-xray --pid 4092 --errors-only -output json
```

### 🐳 Container Crashes & CPU CFS Throttling (`app/docker-monitor`)
Triage container OOM kills, noisy neighbors, and cgroup bandwidth throttling:
```bash
# Launch container diagnostics with human-readable container names
sudo eprobe run app/docker-monitor

# Isolate diagnostics to a specific container PID
sudo eprobe run app/docker-monitor --pid 14208
```

### 🔐 Universal Plaintext TLS Inspection (`app/universal-tls-sniffer`)
Intercept decrypted HTTPS/HTTP2 traffic via OpenSSL uprobes without installing proxy certificates:
```bash
# Launch TLS decryption with automatic credential redaction (Bearer tokens masked by default)
sudo eprobe run app/universal-tls-sniffer

# Filter for a specific API domain and capture only HTTP errors (4xx & 5xx)
sudo eprobe run app/universal-tls-sniffer --host api.stripe.com --errors-only
```

### 🌐 HTTP Ingress & Microsecond TTFB Cascades (`app/http-tracer`)
Analyze request latency, slow response times, and 5xx cascades:
```bash
# Trace HTTP traffic on port 8080 with 20ms slow request alert
sudo eprobe run app/http-tracer -port 8080 -slow-ms 20
```

### 🛡️ Process Execution & Privilege Escalation (`sec/exec-audit`)
Audit process executions, 256-byte arguments, and parent-child lineages across `sudo`:
```bash
# Launch real-time process execution forensics
sudo eprobe run sec/exec-audit

# Stream structured NDJSON to SIEM or file
sudo eprobe run sec/exec-audit -output json
```

---

## ⌨️ TUI Navigation & Shortcuts

When running in interactive TUI mode (`eprobe run <module>`), navigate smoothly across multi-page diagnostic dashboards:

| Shortcut | Action | Description |
| :---: | :--- | :--- |
| **`1` – `9`** | **Direct Chapter Jump** | Instantly jumps to the corresponding diagnostic view page |
| **`[` / `]`** | **Previous / Next Page** | Cycles sequentially through multi-page diagnostic views |
| **`Tab`** | **Cycle Active Pane** | Moves focus between layout panes (highlighted with colored border) |
| **`m`** | **Maximize / Restore** | Expands the focused pane to 100% full screen (press again to restore) |
| **`Enter`** | **Inspect Event** | Opens deep inspection modal (shows full SQL queries, HTTP payloads, headers) |
| **`/`** | **Dynamic Filter** | Activates real-time substring filtering on active stream or leaderboard |
| **`Space` / `p`** | **Pause / Resume** | Pauses live stream to inspect high-frequency events without terminal jitter |
| **`↑` / `↓`** | **Navigate Rows** | Moves selection cursor through table events or trace tree nodes |
| **`←` / `→`** | **Fold / Unfold Tree** | Collapses or expands the selected trace tree branch |
| **`e`** | **Toggle All Branches** | Expands or collapses all branches across the entire trace tree |
| **`?`** | **Help & Brief Modal** | Displays module metadata, mission statement, and keybindings |
| **`Esc`** | **Dismiss / Back** | Closes active inspect modal, search bar, or restores maximized pane |
| **`q` / `Ctrl+C`**| **Graceful Detach** | Safely unlinks eBPF probes from the kernel and cleans up BPF maps |

---

## ☁️ Live Web Collaboration & SaaS Streaming

Need to triage collaboratively or export a sanitized `.md` AI Report from your browser? Stream live telemetry to `https://eprobe.io` (includes **Free 15-Minute Solo Web Console** sessions with no signup, plus **Team War-Room** shared URLs):

```bash
# Extract live kernel telemetry to collaborative Web Diagnostic View
sudo eprobe run app/docker-monitor --stream-token 3a4b9c1d-8e7f-4a5b-9c8d-7e6f5a4b3c2d
```

Renders a live terminal monitor with connection health and bandwidth metrics:

```text
┌─ eprobe Incident Telemetry Ingestion ──────────────────────────────────┐
│  Connection:       ● CONNECTED (Port 443 / TLS)                        │
│  Target Broker:    https://stream.eprobe.io                            │
│  Stream Token:     3a4b9c1d-8e7f-4a5b-9c8d-7e6f5a4b3c2d               │
│  Module:           app/docker-monitor (2.4.6)                          │
│  Handshake:        ✔ Manifest Synchronized                             │
│  Session Time:     00:03:42                                            │
│                                                                        │
│  ── Data Transfer & Network Statistics ──────────────────────────────  │
│  Events Streamed:  14,820 events  (Rate: 260 evt/s)                    │
│  Micro-Batches:    296 batches (50ms interval)                         │
│  Data Transferred: 138.4 KB  (Raw: 1.12 MB, -87.6% Gzip savings)       │
│                                                                        │
│  👉 Live Diagnostic View:                                              │
│  https://eprobe.io/dashboard/app-docker-monitor/3a4b9c1d-8e7f-4a5b...  │
│                                                                        │
│  Press [Ctrl+C] or [q] to stop extraction and clean detach probe.      │
└────────────────────────────────────────────────────────────────────────┘
```

---

## 📁 Diagnostic Modules Catalog

Modules are organized into focused operational domains in the Remote Registry:

| Domain | Module | Description | Fast Command |
| :--- | :--- | :--- | :--- |
| **`perf/`** | `perf/stall-tracer` | Off-CPU stalls, D-state storage sleep, scheduler preemption & futex contention | `sudo eprobe run perf/stall-tracer` |
| **`sys/`** | `sys/syscall-xray` | Production-safe `strace` alternative: `ENOENT`/`ECONNREFUSED`, paths & `syscall_stats` | `sudo eprobe run sys/syscall-xray --pid <PID>` |
| **`app/`** | `app/docker-monitor` | Container resource consumption, CPU throttling, OOMs & block I/O stream | `sudo eprobe run app/docker-monitor` |
| **`app/`** | `app/universal-tls-sniffer` | Plaintext HTTPS/HTTP2 inspection via OpenSSL uprobes with auto-sanitization | `sudo eprobe run app/universal-tls-sniffer` |
| **`app/`** | `app/http-tracer` | HTTP status codes, microsecond TTFB, W3C distributed trace trees & 5xx cascades | `sudo eprobe run app/http-tracer` |
| **`app/`** | `app/mysql-monitor` | Query execution latency, slow query leaderboards & table-level locks | `sudo eprobe run app/mysql-monitor` |
| **`sec/`** | `sec/exec-audit` | Process execution forensics, 256-byte args, parent-child lineages & login UIDs | `sudo eprobe run sec/exec-audit` |
| **`log/`** | `log/stderr-capture` | Kernel-level capture of stderr writes (`fd == 2`) and unhandled crashes | `sudo eprobe run log/stderr-capture` |

> [!TIP]
> Run `eprobe search` to discover all available modules from the registry, or `eprobe help <module>` for dedicated module documentation, attach points, and flags.

---

## 🛠️ CLI Reference & Commands

```bash
eprobe run <module> [flags]      # Execute diagnostic module (auto-pulls if missing)
eprobe pull <module>             # Download and verify module from registry
eprobe list                      # List locally cached modules
eprobe search                    # Search remote registry for available modules
eprobe describe <module>         # Display configuration and layout of a cached module
eprobe update <module>           # Sync local module cache with latest registry release
eprobe remove <module>           # Delete cached module from disk (alias: rm)
eprobe help [module]             # Show general CLI help or dedicated per-module help
eprobe version                   # Display CLI version
```

### Global Flags

| Flag | Description | Default |
| :--- | :--- | :--- |
| `-output <format>` | Output mode: `tui` (interactive), `text`, `json`, `ndjson`, or `stream` | `tui` |
| `--module-file <path>` | Load a local `.epm` archive or unpacked module directory offline (skips registry) | (none) |
| `--pid <PID>` | Filter events by process PID | `0` (all) |
| `-port <port>` | Filter events by TCP/UDP port number | `0` (all) |
| `--comm <name>` | Filter events by process command name | (none) |
| `--host <domain>` | Filter HTTP/TLS events by host header or SNI | (none) |
| `--errors-only` | Filter HTTP events exclusively to 4xx and 5xx errors | `false` |
| `--slow-ms <ms>` | Highlight/alert slow operations exceeding threshold in milliseconds | `0` |
| `--no-sanitize` | Disable default credential masking (reveals Authorization Bearer tokens) | `false` |
| `-stream-token <UUID>` | SaaS portal stream token for real-time collaboration | (none) |
| `-stream-url <URL>` | Streaming broker URL | `https://stream.eprobe.io` |
| `-registry <URL>` | Remote module registry API | `https://api.eprobe.io` |

---

<details>
<summary><b>🏗️ Architecture & Internal Data Flow (Click to expand)</b></summary>

### System Architecture

```
 +--------------------------------------------------------------------------+
 |                              LOCAL CLIENT                                |
 |                                                                          |
 |  +---------------+      (1) CLI Command       +-----------------------+  |
 |  |  Operator CLI | -------------------------> |     Runtime Engine    |  |
 |  +---------------+                            +-----------------------+  |
 |                                                           |              |
 |  +---------------+      (4) Load Bytecode                 |              |
 |  | Linux Kernel  | <--------------------------------------+              |
 |  +---------------+                                        |              |
 |         |                                                 | (3) Mount    |
 |         | (5a) Emit Events          (5b) Hash Maps        |     & Listen |
 |         v                                v                v              |
 |  +---------------+             +---------------+                         |
 |  |  Ring Buffer  |             |  BPF Hash     |                         |
 |  +---------------+             |  Maps (Tick)  |                         |
 |         |                      +---------------+                         |
 |         |       (6) Process Telemetry   |        +-----------------------+|
 |         +----------------------------->|------->|  Telemetry Pipeline   ||
 |                                                  +-----------------------+|
 |                                                           |              |
 +-----------------------------------------------------------|--------------+
                                                             |
                 +-------------------------------------------+
                 | (2) Get Module                            | (7) WSS Ingestion (443)
                 v                                           v
   +---------------------------+               +---------------------------+
   |   REMOTE REGISTRY         |               |   WEB INSPECTOR           |
   |   (Signed Packages)       |               |   (Diagnostic Views & RCA)|
   +---------------------------+               +---------------------------+
```

### Module Package Schema (`manifest.yaml`)

Each dynamic diagnostic module is packaged into an `.epm` bundle containing the compiled CO-RE ELF bytecode (`program.o`), Ed25519 signature (`manifest.sig`), and a declarative `manifest.yaml`:

```yaml
name: perf/stall-tracer
version: 1.0.0
description: "High-resolution off-CPU scheduler stall diagnostics"
attach_points:
  - type: raw_tracepoint
    symbol: sched_switch
    section: raw_trace_sched_switch
maps:
  - name: stall_events
    type: ringbuf
    event_struct: stall_event_t
    event_schema:
      - { name: pid, type: uint32 }
      - { name: comm, type: string, length: 16 }
      - { name: container_id, type: string, length: 16, format: container_id }
      - { name: duration_us, type: uint64 }
tui_hints:
  pages:
    - name: "Scheduler Stalls Overview"
      panes:
        - name: stall_events_stream
          type: stream
          map_name: stall_events
          columns:
            - { field: time, width: 10 }
            - { field: pid, width: 8, bold: true, color: "#FFA500" }
            - { field: comm, width: 16 }
            - { field: duration_us, width: 12 }
```
</details>

<details>
<summary><b>🔨 Building from Source & Developer Setup (Click to expand)</b></summary>

### Prerequisites
* Linux OS with Kernel 5.8+ (CO-RE enabled)
* `/sys/kernel/btf/vmlinux` available on target host
* Go 1.21+ (only needed if compiling from source)

### Build Commands
```bash
# Clone the repository
git clone https://github.com/eprobe-dev/eprobe.git
cd eprobe

# Run unit tests
go test -v ./...

# Compile standalone static binary
make build

# Verify self-compiled unsigned probes offline (from github.com/eprobe-dev/eprobe-modules)
sudo ./eprobe run --module-file ../eprobe-modules/dist/perf-stall-tracer.epm
```
</details>

---

## 🔒 Security & Graceful Clean Detach

- **Zero Host Mutation**: Probes attach in read-only mode via kernel tracepoints, kprobes, and uprobes.
- **Instant Clean Detach**: Pressing `Ctrl+C` or `q` traps `SIGINT`/`SIGTERM` to safely detach all probes from the kernel and purge allocated BPF ring buffers and hash maps, leaving zero residual background daemons.
- **Cryptographic Trust**: Every remote module manifest and bytecode bundle is verified via Ed25519 signatures before execution (overrideable for self-hosted/BYOC registries via `EPROBE_PUBLIC_KEY`).
- **Default Credential Masking**: Authorization headers, Bearer tokens, and API keys are automatically sanitized (`**********`) during live inspection and streaming.

---

## 📄 License
Copyright (c) 2026 **eprobe contributors**. The CLI, TUI, and CO-RE loader are licensed under the **Apache License 2.0** — see [LICENSE](LICENSE).
All open-source eBPF kernel probe `.c` sources in [`eprobe-dev/eprobe-modules`](https://github.com/eprobe-dev/eprobe-modules) are dual-licensed under **`GPL-2.0-only OR MIT`** (`SEC("license") = "Dual MIT/GPL"`).
