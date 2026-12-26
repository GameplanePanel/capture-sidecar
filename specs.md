# capture-sidecar — Specification

> This repository is checked out as the `capture-sidecar/` submodule of [GameplanePanel/Gameplane](https://github.com/GameplanePanel/Gameplane). Paths such as `docs/`, `operator/`, `api/`, `charts/` and `web/` below refer to that repository.

**Status:** pre-v1 (Gameplane v0.6.3), implementation complete  
**Module / command:** `github.com/GameplanePanel/gameplane/capture-sidecar`  
**Dependencies (current):** stdlib + external libraries for packet capture and filtering (github.com/gopacket/gopacket, golang.org/x/net, golang.org/x/sys); versions in `go.mod`

## Purpose

### Separate node diagnostic worker (#714)

The image also contains `/capture-tool` without file capabilities. Its
`--node-worker` mode accepts only an operator-generated JSON identity tuple
(GameServer/NetworkCapture/Pod UIDs, node, exact containerd ID), filter and
bounded limits. It finds the container's processes by exact Pod/container cgroup
match and pins the oldest one (earliest start time, lowest PID on a tie), which
is the container's main process; game pods share one PID namespace, so "PID 1"
is the pause container and cannot be used. A short-lived exec probe or `kubectl
exec` child is therefore not chosen, and a process that exits during the scan is
skipped. It pins proc/network namespace descriptors, verifies cgroups
immediately before/after setns on a dedicated locked OS thread, then opens an
eth0 AF_PACKET socket. The locked thread exits; it is never returned to the
thread pool. Ongoing identity checks cancel capture, including idle packet
streams. No host PID/path, socket, mount or Kubernetes token is supplied.
Linux/containerd, systemd/cgroupfs paths are supported; other runtimes and host
networking fail.

The identity file is group-readable as soon as it is reserved, before any packet
is written; the PCAP and the atomically published result file are group-readable
only after finalization. A separate nonroot `--artifacts-only` process exposes
UID-bound download/delete and header-bound status, never start/stop/raw socket
operations. The controller removes the privileged Job/Pods before publishing
completion. SIGTERM finalizes a partial capture; changed identity publishes a
failed result. Host capability blast radius remains node-wide despite the
per-server authorization and exact target selection.

Optional packet capture sidecar injected into game pods to record network traffic for protocol reverse-engineering. The sidecar uses AF_PACKET live capture to collect packets matching a BPF filter expression, write them to a PCAPNG file on a pre-provisioned emptyDir volume, and expose a mTLS-authenticated HTTP control endpoint (`:9091`) for the operator and API to start/stop/monitor captures and download the resulting files.

> **Current state:** Full implementation with AF_PACKET socket handling, PCAPNG writing, BPF filter compilation, mTLS authentication, and HTTP control endpoint. Dependencies are pinned in go.mod. Unit tests for capture, filter, writer, and handlers are co-located with their implementations. TTL-based expiry reconciliation (`NetworkCaptureReconciler.expireCapture`, `operator/internal/controller/networkcapture_controller.go`) and the dashboard UI (`web/src/components/CaptureWidget.tsx`, `web/src/routes/tabs/settings/NetworkCapture.tsx`) are both implemented — see "Planned" below for the one remaining gap (F-190).

## Responsibilities (Design)

### Remote capture identity

Remote gateway downloads and cleanup require the GameServer UID and
NetworkCapture UID, in addition to the capture name. The operator supplies these
identities when starting a capture and injects the GameServer UID into the
sidecar. The sidecar persists the capture's identity beside its data so a
restart or bounded in-memory history eviction cannot lose the binding. A reused
name, different server identity or legacy unbound capture cannot use the remote
route. Existing local control routes remain compatible; mTLS, path validation,
completion checks and file lifetime rules still apply. The gateway exposes only
the explicit download and cleanup operations, never arbitrary sidecar proxying.
Bound cleanup retains an identity tombstone after removing the PCAP, so a retry
for the same UIDs can confirm deletion while another UID remains rejected.
DELETE returns 204 for this matching binding, including tombstone retries. It
returns 410 only after validating the route and current server UID, ruling out
active or flushing writers, and confirming that both identity and PCAP entries
are absent in the capture directory. Dangling symlinks, inaccessible storage,
unbound PCAPs and mismatched identities do not count as absence. Downloads keep
their existing identity requirement; a generic 404 is never cleanup proof.

These are the responsibilities of the sidecar:

1. Bind an AF_PACKET socket to the pod's primary network interface and enter live capture mode.
2. Accept a compiled BPF filter expression and apply it in the kernel and again before a frame can reach the capture writer.
3. Write captured packets to a PCAPNG file on `/tmp/captures` using standard `gopacket/pcapgo.NgWriter` format, readable by `tcpdump`, Wireshark, and other third-party tools.
4. Enforce hard duration and size limits: stop capturing when `(now - startTime) >= maxDurationSeconds` or `bytesWritten >= maxSizeBytes`, whichever comes first.
5. Serve an mTLS-authenticated HTTP control endpoint on `0.0.0.0:9091` with six operations: start a capture (`POST /captures/{id}/start`), stop a capture (`POST /captures/{id}/stop`), poll status (`GET /captures/{id}/status`), download the completed file (`GET /captures/{id}/file`), delete a finished capture's file (`DELETE /captures/{id}`), and an unauthenticated-at-the-mux-level liveness check (`GET /healthz`, see Security Considerations #1 and F-193).
6. Validate mTLS certificates against the cluster CA and reject unauthenticated requests.
7. Prevent multiple simultaneous captures on the same sidecar instance (409 Conflict if a duplicate capture ID arrives while one is running).
8. Monitor disk space and gracefully stop a capture if the emptyDir volume fills (`ENOSPC` handling).
8a. Refuse to *start* a capture that would push the volume's retained (not-yet-expired) files plus the new capture's own `maxSizeBytes` past a configured budget (507 Insufficient Storage), so retained files alone can never accumulate past the emptyDir's `SizeLimit` and trigger a kubelet eviction of the pod (F-187).

    **Deleting a capture through the API frees its budget (F-261).** Local cleanup calls `DELETE /captures/{id}` directly over mTLS and retains its best-effort behavior if the sidecar is unreachable. Remote cleanup uses the gateway's server/capture UID-bound route. It must confirm sidecar cleanup before removing the CR; a failure retains the CR for retry. In either case the volume-budget check still counts any retained PCAP bytes and prevents new captures from exceeding the volume limit.
9. Keep capture identity metadata beside the PCAP on the Pod's emptyDir. It survives a sidecar process restart, but not Pod deletion. In-memory status history is bounded and does not replace the durable identity check; the sidecar does not automatically retry captures after restarting.

## Non-goals / boundaries

- Does **not** run the game server itself — that is the operator's and the game container's job.
- Does **not** authenticate operators or enforce access control — that is the API's job (RBAC applies to the API tier, not the sidecar).
- Does **not** modify game traffic or the game container — it captures passively via the shared pod network namespace.
- Does **not** rewrite completed captures — kernel filtering and the matching BPF output guard run before any packet is written.
- Does **not** persist or replicate captures across pod restarts — files live on emptyDir and are lost when the pod is deleted.
- Does **not** implement protocol parsing or protocol-specific logic — it is protocol-agnostic; filtering is done via generic BPF expressions.
- Does **not** implement a general proxy — it serves its own files over mTLS; the optional per-cluster gateway exposes only its explicit bound file operations.

## Current Implementation

### Directory & package layout

```
capture-sidecar/
├── cmd/
│   ├── main.go                    # Entry point: env and flags, mTLS server on :9091, node-worker and artifacts-only modes, shutdown
│   ├── main_test.go               # envOrDefault, default volume budget
│   └── budget_test.go             # CAPTURE_VOLUME_BUDGET_BYTES parsing
├── internal/
│   ├── auth/
│   │   ├── tls.go                 # mTLS server config, per-handshake certificate reload, client-cert middleware
│   │   ├── caller.go              # role check of the caller (Gameplane spec 057)
│   │   ├── caller_test.go
│   │   ├── tls_test.go
│   │   └── tls_rotation_test.go   # projected Secret rotation
│   ├── capture/
│   │   ├── afpacket.go            # AF_PACKET TPacket source, userspace BPF output guard, Capturer read loop
│   │   ├── filter.go              # CompileFilter: validation entry point and structural checks
│   │   ├── expression.go          # filter language parser
│   │   ├── program.go             # conditions and their translation to BPF
│   │   ├── writer.go              # PCAPNG writing via pcapgo.NgWriter; size/duration/disk-full limits
│   │   └── *_test.go
│   ├── capturefile/
│   │   ├── capturefile.go         # capture volume file names and capture id check, shared by the HTTP server and the node worker
│   │   └── *_test.go
│   ├── httpserver/
│   │   ├── server.go              # Server, NewServer, Routes, /healthz, capture id validation, shared constants
│   │   ├── state.go               # per-capture state, snapshots, bounded finished-capture history
│   │   ├── api.go                 # JSON request and response bodies
│   │   ├── start.go               # POST start: checks, volume budget, packet source, identity binding, packet loop
│   │   ├── stop.go                # finish (terminal state), POST stop, shutdown finalization
│   │   ├── status.go              # GET status
│   │   ├── files.go               # GET file, DELETE, capture file path containment
│   │   ├── identity.go            # identity files, bound /v1/targets routes, tombstones
│   │   ├── artifacts.go           # --artifacts-only routes for node worker results
│   │   └── *_test.go
│   └── nodecapture/
│       ├── worker.go              # --node-worker: config checks, target process lookup, setns, capture, result file
│       └── *_test.go
├── Dockerfile                     # builds /capture-sidecar (setcap cap_net_raw+ep) and /capture-tool (no file capabilities)
├── .testcoverage.yml              # 70% coverage gate
└── specs.md                       # This file
```

All packages have co-located tests that run without root, `CAP_NET_RAW` or a real NIC: the HTTP server takes an injected packet source, and the node worker's capture loop takes an injected source and identity check.

### Packages

**`internal/capture/afpacket.go`**: Establishes AF_PACKET socket via gopacket/afpacket.TPacket with MMap'd kernel buffers. Compiles the filter and prepares its BPF VM before opening the socket, retains kernel filtering, and checks every received frame against the same program before snaplen truncation or output. Reads packets via a bounded poll (250 ms) so context cancellation and Close stay responsive.

**`internal/capture/filter.go`**: `CompileFilter` parses a filter expression, compiles it to BPF instructions and refuses it before the capture starts when it is invalid (defense-in-depth, complementing API-tier validation). A program that tests nothing (`testsPacketContents`) or has no reachable drop verdict (`canDrop`) is also refused, as a structural backstop.

**`internal/capture/expression.go`**: The parser for the filter language described under "Filtering Guarantee". It refuses every word it does not know instead of skipping it.

**`internal/capture/program.go`**: Turns the parsed conditions into one BPF program. Conditions combine with `all`, `anyOf` and `negated`; the program is built from its end so that every jump target is known, and targets beyond the 255 instructions a conditional jump can skip go through an unconditional jump. A program over the kernel's 4096 instructions is refused.

**`internal/capture/writer.go`**: Writes captured packets to PCAPNG files via gopacket/pcapgo.NgWriter. Enforces hard size and duration limits (stops immediately when either is reached). Detects disk-full conditions (`ENOSPC`) and stops the capture, marking it `failed`/`disk_full`; the partial file is kept and stays downloadable (see "Edge Cases" below). Produces valid PCAPNG files readable by `tcpdump`, Wireshark, and other third-party tools. The capture file is created with mode `0600` (owner-only) and opened with `O_NOFOLLOW`, so a symlink planted at the path is never followed; callers may widen the mode after finalization. A capture file whose header cannot be written is removed, not left behind.

**`internal/httpserver`**: The `:9091` control plane, split by concern (see the layout above). `Routes` registers the legacy capture routes and the UID-bound `/v1/targets` routes (see Endpoints below). `HandleStart` also enforces the volume budget (F-187): before opening a packet source, it sums the bytes of every retained `capture-*.pcapng` file already on `captureDataDir` (`retainedCaptureBytes`) and refuses the start with `507 Insufficient Storage` if that total plus the requested `maxSizeBytes` would exceed `Server.budgetBytes`. A file already deleted (expired, in this system, means deleted by the operator's retention reconciler, or removed by `HandleDelete` when the API deletes its CR — F-261) is simply absent from that sum. `budgetBytes` of `0` disables the check (tests only; see `CAPTURE_VOLUME_BUDGET_BYTES` below). Identity files are capped at 4096 per volume (`maxIdentityFiles`, 507 beyond that), and file-less tombstones older than seven days (`tombstoneMaxAge`) are pruned on each start.

**`internal/nodecapture/worker.go`**: The `--node-worker` mode described under "Separate node diagnostic worker". `Config.Validate` bounds a node capture to a 1024-byte filter, 1–3600 seconds and 1 byte–900 MiB. The result file's `status` is `completed` or `failed`, with fixed messages that never echo raw error text.

**`internal/auth/tls.go`**: Validates mTLS certificates against the cluster CA certificate, reloading the serving pair and client CA on each handshake. `caller.go` adds the role check described under "Transport". The certificate reloader is an exact copy of Gameplane's `agent/internal/auth`; it is planned to move to a shared repository (Gameplane spec 051).

**`cmd/main.go`**: Entry point; reads the environment variables and flags below; constructs the mTLS server; wires the routes (or the artifact routes) and starts listening on `0.0.0.0:9091`; on SIGTERM drains HTTP for up to 30 s, then finalizes any running capture.

### External Dependencies

The module declares the following external dependencies in `go.mod` (versions there):

- `github.com/gopacket/gopacket` — AF_PACKET socket setup (afpacket package) and PCAPNG file writing (pcapgo package). `github.com/google/gopacket` is a different module path and is not used here (F-191).
- `golang.org/x/net` — BPF instructions, assembly and the userspace BPF VM
- `golang.org/x/sys` — `setns` for the node worker

The control server is served over mTLS via `ListenAndServeTLS` with client-certificate verification and never over plain HTTP: a plaintext listener would remove the sidecar's only authentication boundary (see the comment above `server.ListenAndServeTLS` in `cmd/main.go`).

## External Interface / Configuration

### Environment Variables

- **`TLS_CERT_FILE`** (required): Path to the sidecar's mTLS server certificate (e.g., `/etc/tls/tls.crt`).
- **`TLS_KEY_FILE`** (required): Path to the sidecar's mTLS server private key (e.g., `/etc/tls/tls.key`).
- **`TLS_CA_FILE`** (required): Path to the cluster CA certificate for validating client mTLS certificates (e.g., `/etc/tls/ca.crt`).

All three paths are mounted from one Secret that the operator issues: `<server>-capture-tls`, the sidecar's own certificate. In a game pod that an older Gameplane release started, they come from the agent's Secret (`agent-tls` volume) instead.

- **`CAPTURE_VOLUME_BUDGET_BYTES`** (optional): Maximum total bytes of retained capture files plus a new capture's own `maxSizeBytes` that `HandleStart` will admit (F-187). Set by the operator's `buildCaptureEphemeralContainer` (`operator/internal/controller/gameserver_controller.go`), derived from the `captures` emptyDir's own `SizeLimit` with a 10% safety margin (`captureVolumeBudgetBytes`), so it can never drift from the volume the kubelet actually enforces. Unset, unparsable, `0` or negative falls back to the same 1Gi-minus-10%-margin default hardcoded in `cmd/main.go` (matches `charts/gameplane/values.yaml`'s documented 1 GiB volume limit); a set but invalid value also logs an error. The check cannot be turned off through this variable.
- **`GAMEPLANE_SERVER_UID`** (optional): The GameServer UID this sidecar serves. Starts that carry a `serverUID` must match it, and the bound `/v1/targets` routes compare against it. Unset means bound starts and routes are refused.
- **`NODE_CAPTURE_CONFIG`** (node worker only): The JSON `nodecapture.Config` the operator generates. Invalid JSON or a config that fails `Validate` exits non-zero.

### Flags

- **`--node-worker`**: Run one operator-bound node diagnostic capture and exit (see "Separate node diagnostic worker").
- **`--artifacts-only`**: Serve finished node worker artifacts without any capture control. Combining it with `--node-worker` is refused.

### HTTP Server Configuration

**Listen Address**: `0.0.0.0:9091` (all pod network interfaces).

**Transport**: TLS with mTLS. All endpoints require both the sidecar's server certificate and the client's certificate (API server connecting with its own certificate). The sidecar validates the client certificate against the cluster CA.

**Who may call**: Gameplane's certificates name the part they belong to in one URI, `spiffe://gameplane.internal/ns/<namespace>/[server/<name>/]part/<role>`. When the sidecar's own certificate names a part, it uses TLS 1.3 only and refuses in the handshake every caller whose role is not `api`, `gateway` or `operator`. When its certificate names none, it was issued from the agent CA of an older release, and any client certificate of that CA is accepted as before. The certificate is read again for every handshake, so the change from one to the other needs no restart.

**Port**: The existing `<gs>-agent` Kubernetes Service exposes this port numerically as target port 9091 (alongside the existing agent port). No separate Service or port declaration is needed.

### Endpoints

`contracts/capture-sidecar.md` (the original design contract) describes these routes with a `:start`/`:stop` colon-suffix form, matching the chi-style convention used elsewhere in this codebase. `net/http.ServeMux` (what `Routes` in `server.go` actually registers on) does not accept that form — a wildcard segment must be exactly `{name}` — so the routes below are the real, implemented paths (see the doc comment on `Server.Routes` for why this had to diverge from the contract):

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/captures/{id}/start` | POST | Start a capture with filter, duration/size limits |
| `/captures/{id}/stop` | POST | Stop a running capture; finalize and close the file |
| `/captures/{id}/status` | GET | Poll capture status (running or completed) and stats |
| `/captures/{id}/file` | GET | Download the completed PCAPNG file |
| `/captures/{id}` | DELETE | Delete a finished capture's backing file (204 on success or if already absent, 409 if the capture is still running); called by the API's `captureDelete` handler (F-261) and by the operator's retention reconciler |
| `/v1/targets/{serverUID}/captures/{id}/uids/{captureUID}/file` | GET | Download a finished capture bound to this GameServer and NetworkCapture UID (404 on any identity mismatch, 409 while running, 410 once the file is gone) |
| `/v1/targets/{serverUID}/captures/{id}/uids/{captureUID}/file` | DELETE | Remove a bound capture's file and keep its identity as a tombstone (204, also on retries for the same UIDs; 409 while running; 410 only when both identity and file are absent) |
| `/healthz` | GET | Liveness check; not wrapped in the mTLS middleware at the mux level, but unreachable without a client certificate regardless — see `HandleHealthz`'s doc comment (F-193). Nothing calls this route today, since ephemeral containers cannot be probed. |

The legacy `stop`, `status`, `file` and `DELETE` routes accept optional `X-Gameplane-Server-UID` and `X-Gameplane-Capture-UID` headers (a start carries the same pair as `serverUID`/`captureUID` in its body). A `file` or `DELETE` request that sends either header gets exactly the bound route's check against the identity file; `stop` and `status` compare the headers with the capture's in-memory state. With `--artifacts-only`, only `GET /healthz`, `GET /captures/{id}/status` (identity headers required) and the two `/v1/targets` routes exist, and a download is served only once the node worker's result reads `completed`.

**Error responses** are plain text (e.g., `invalid filter: <syntax error>`, `capture 'cap-...' not found`), matching the codebase convention in `api/internal/httperr/httperr.go`.

## Capture File Format and Guarantees

### File Location

**Path**: `/tmp/captures/capture-<captureId>.pcapng`

**Format**: PCAPNG (Pcap Next Generation), produced by `github.com/gopacket/gopacket/pcapgo.NgWriter`.

**Snaplen**: Full capture (65535 bytes per packet; no truncation).

**Timestamp Precision**: Nanosecond precision.

**Interfaces**: PCAPNG will include interface metadata (eth0, snaplen, filter expression recorded in the interface block).

### Filtering Guarantee (FR-011)

**At-Capture Filtering**: The BPF filter is applied by `gopacket/afpacket.TPacket` at the kernel level. Its socket starts receiving before `SetBPF` can attach the filter, so the same compiled program also evaluates every original frame before snaplen truncation or delivery to the writer. This rejects non-matching frames already queued during socket startup. VM construction or evaluation errors fail closed; rejected frames never reach the PCAP writer. This guarantees:
- 100% of packets in the file match the filter.
- 0% of non-matching packets are included.
- No post-processing or offline filtering.

**Filter Compilation**: The sidecar compiles filter expressions itself (`capture.CompileFilter`). If compilation fails (defense-in-depth), the start request returns HTTP 400 with the error. An empty filter is refused with 400: only the control plane can build the default port filter.

**Filter Language**: a subset of `pcap-filter(7)`, with the same meaning. Anything else is refused with 400, never ignored.

| Form | Example |
|---|---|
| Protocol: `tcp`, `udp`, `ip`, `ip6`, `arp`, `rarp` | `udp` |
| `[tcp\|udp] [direction] port N` | `tcp dst port 25565` |
| `[ip\|ip6\|arp\|rarp] [direction] host ADDRESS` | `src host 192.168.1.5` |
| `[ip\|ip6\|arp\|rarp] [direction] net NETWORK/BITS` | `net 10.0.0.0/8` |
| `ether [direction] host MAC` | `ether host 00:01:02:03:04:05` |

- A direction is `src`, `dst`, `src or dst` (the default) or `src and dst`. `host` can be left out after one: `src 192.168.1.5`.
- Combine with `not` (`!`), `and` (`&&`), `or` (`||`) and parentheses. `not` binds tightest. `and` and `or` have equal precedence and group from the left: `a or b and c` means `(a or b) and c`.
- A bare value repeats the qualifiers before it: `port 53 or 80`.
- `port` without a protocol matches TCP, UDP and SCTP. `host` and `net` without one also match ARP and RARP for an IPv4 address.
- Not supported: host and port names, `portrange`, `proto`, byte tests such as `tcp[13] = 2`, `icmp` and other protocols, `less`, `greater`, `broadcast` and `multicast`.

### Limits and Enforcement

**Duration**: Capture stops when `(now - startTime) >= maxDurationSeconds`. Hard limit; enforced by a timer.

**Size**: Capture stops when `bytesWritten >= maxSizeBytes` (checked after each packet write, so the final file may exceed the limit by one packet, at most one snaplen plus block overhead). Hard limit.

**Either-Or Semantics**: Capture stops when either limit is reached first. The `stoppingReason` field in status indicates which: `max_duration_reached` or `max_size_reached`.

## Packet Capture Pipeline

### Startup Flow

1. Receive a start request with `{filter, maxDurationSeconds, maxSizeBytes}` and, from the operator, `{serverUID, captureUID}`.
2. Check the id, limits and identity; refuse an empty filter; compile the filter and reject it on error (400).
3. Refuse with 409 while another capture is running or still finalizing; refuse with 507 when the volume budget would be exceeded.
4. Open the AF_PACKET source with the compiled filter (500 if that fails, so a capture that cannot record never reports `running`).
5. Prune old tombstones and check the name: an existing identity file means the name is retained (409), and the identity file cap gives 507. A bound start (with `captureUID`) also refuses an existing PCAP of that name and writes `capture-<id>.identity.json` atomically.
6. Create the PCAPNG file at `/tmp/captures/capture-<id>.pcapng`. A file whose header cannot be written is removed.
7. Publish the capture as current, arm the max-duration timer, start the packet loop in its own goroutine, and return HTTP 200 with status `running`.

### Packet Processing

1. For each packet that passes the filter, the writer first checks the duration limit (a packet past the deadline is not written), writes the packet, then checks the size limit (the packet that crosses it is kept).
2. On a limit: the packet loop stops and the capture is finalized as `completed` with the limit's reason.
3. On the duration timer or an explicit stop request: the capture's context is cancelled and it is finalized at once.
4. On a read or write failure: the capture is finalized as `failed` (`disk_full` for `ENOSPC`, else `error`).

### Shutdown

- On any stop (explicit `stop`, limit, timer, failure): close the writer (flush all blocks), then publish the terminal status, so an observer that sees a non-`running` status always finds a closed file.
- On disk full (`ENOSPC`, usually at the final flush): mark the capture `failed` / `disk_full` and keep the partial file downloadable (see "Edge Cases").
- A stop that arrives while another path is still finalizing the same capture (a concurrent stop, the timer or the packet loop) waits for that path, up to 5 s, and answers with the terminal state, never `running`. If the file is still being flushed after 5 s it answers `503` with `Retry-After: 1` and the body `capture is still finalizing`; the operator retries the stop rather than completing the capture.
- On SIGTERM: drain HTTP for up to 30 s, then finalize the running capture (`FinalizeCurrentCapture`) so its file is valid. A capture another path is already finalizing is waited for until its file is closed (warning every 5 s; the pod's termination grace period is the only bound) rather than skipped, so the process never exits mid-flush.
- On sidecar crash: the partial file is left on disk; the operator detects the missing sidecar and marks the capture `failed`.

## Key Invariants (Design)

1. **Filter validation before capture**. The filter is compiled and its kernel instructions and userspace VM prepared before any AF_PACKET socket is opened. An invalid filter expression is rejected with HTTP 400 before any state is created. Every received frame must pass the same BPF program before output, including frames queued before the kernel filter was installed. This is defense-in-depth; the API tier also validates filters before creating a NetworkCapture CRD.

2. **Hard duration and size limits**. Both are enforced strictly: the capture stops as soon as either limit is reached and no further packets are accepted afterward. For the size limit specifically, the check runs *after* each packet is written (see "Edge Cases" → "Max-size auto-stop and on-disk accounting" below), so the single packet that crosses `maxSizeBytes` is included in the file — every packet after that one is rejected. The PCAPNG file is valid and complete even on a limit-triggered stop.

3. **File capabilities grant it, not `securityContext.capabilities.add` alone**. Raw-packet access (`CAP_NET_RAW`) is granted via a file capability on the sidecar's own binary (`setcap cap_net_raw+ep`), not via Kubernetes' `securityContext.capabilities.add`. Kubernetes does not set ambient capabilities; under a non-root `runAsUser`, `add: ["NET_RAW"]` by itself grants nothing (the effective set is cleared on `execve`). The container's `securityContext.capabilities` does list `Drop: ["ALL"], Add: ["NET_RAW"]`, but the `Add` exists only to keep NET_RAW in the process's *bounding* set — `Drop: ["ALL"]` alone would empty the bounding set too, and the kernel refuses to grant a file capability at `execve` that isn't in the bounding set (EPERM). The process's effective set is still empty at start; the actual grant comes from the setcap'd binary at exec. The file capability is ignored under `no_new_privs`, which is set when `allowPrivilegeEscalation: false`; therefore, `allowPrivilegeEscalation: true` is mandatory for this container, trading off that one flag to preserve `runAsNonRoot: true`.

4. **No capability on the game container**. The game container's `securityContext` is never modified. It retains its existing security posture and does not gain raw-packet capabilities. Elevated privileges are scoped to the capture container's own binary only.

5. **Cannot be removed once injected**. Ephemeral containers, once injected into a running pod, cannot be removed via the Kubernetes API — the `pods/ephemeralcontainers` subresource does not support deletion. When capture is disabled on a GameServer, the sidecar container persists in `pod.status.ephemeralContainerStatuses` until the pod is next recreated (e.g., via a new StatefulSet rollout). This asymmetry is accepted and documented as a constraint.

6. **One capture per sidecar instance**. Multiple simultaneous captures on the same sidecar are rejected with HTTP 409 (`capture '{id}' already in progress`, naming the capture that is actually running, not the rejected request's id — F-192). This is enforced in-memory; the authoritative per-GameServer concurrency lock lives in the operator's NetworkCaptureReconciler.

7. **Exact handshake byte preservation**. The sidecar does not modify or interpret captured packets beyond filtering. The PCAPNG file preserves the exact bytes received from the kernel.

8. **Ephemeral**. The only state that outlives the sidecar process is on the Pod's emptyDir: capture files and their identity files (see "Remote capture identity"). Each sidecar instance is independent; captures are not replicated or synchronized across multiple instances. Partial files left by a crashed sidecar are cleaned up by the pod's deletion or an explicit operator action.

## Edge Cases (US5 — implemented, verified against source)

This section describes verified behavior in `internal/capture/writer.go` and `internal/httpserver/` (`start.go`, `stop.go`).

### Max-size auto-stop and on-disk accounting

`Writer.WritePacket` tracks `bytesWritten` against real on-disk cost, not payload size: each packet's fixed Enhanced Packet Block overhead (28-byte header + 4-byte trailer = `epbFixedOverheadBytes`, 32 bytes) plus its snaplen-truncated payload plus 4-byte alignment padding. The check runs *after* the packet is written, so the packet that crosses `maxSizeBytes` **is** written to the file — the limit means "stop now that we've reached it", not "reject the packet that would exceed it". Every `WritePacket` call after the limit is reached returns an error wrapping `ErrLimitReached` without writing anything further. `LimitReason()` reports `max_size_reached`.

### ENOSPC / disk-full handling

`pcapgo.NgWriter` buffers writes through an internal 4096-byte `bufio.Writer` (`pcapgo/ngwrite.go`: `NewNgWriterInterface` calls `bufio.NewWriter(w)`). This means a full disk usually does **not** surface from `WritePacket` — small packets accumulate in that buffer, and a write to the real underlying file only happens once the buffer fills or `Flush`/`Close` runs. `Writer.Close` calls the PCAPNG writer's `Flush()`; if that fails with an error wrapping `syscall.ENOSPC` (checked with `errors.Is`, so it matches whether the error arrives bare or wrapped the way real file-write errors are, e.g. inside `*fs.PathError`), `Close` sets `limitReason = LimitReasonDiskFull` (`"disk_full"`) before returning the error. `WritePacket`'s own write path performs the identical ENOSPC check, covering the case where a packet's write happens to trigger the bufio buffer's internal flush.

**A disk-full capture is never reported as a clean "completed".** In `httpserver.Server.finish`, a non-nil error from `state.writer.Close()` always sets `status = statusFailed`, and if `errors.Is(err, syscall.ENOSPC)` it also sets `reason = reasonDiskFull` — regardless of what reason originally triggered the stop. So a duration- or size-triggered stop that *also* hits ENOSPC during its finalizing flush is still reported `failed` / `disk_full`, overriding the triggering reason.

**The partial file is kept, not deleted.** The implemented behavior deliberately retains the file. `runCapture`'s comment in `start.go` states the file "already holds real packets and stays downloadable" after any failure, disk-full included, because a partial capture is still useful for the protocol-reverse-engineering use case this feature exists for. `HandleDownload` continues to serve the file once the capture reaches a terminal state. This is an intentional design decision, not an unimplemented gap — do not add file deletion on ENOSPC to "match" the older language.

### Max-duration auto-stop lifecycle

`HandleStart` arms `time.AfterFunc(time.Duration(maxDurationSeconds)*time.Second, ...)` immediately after publishing the capture as `s.currentCapture`, closing over that specific `*captureState` by pointer identity. On expiry it calls `s.finish("", state, reasonMaxDuration, nil)` — the same finalization path an explicit `POST /captures/{id}/stop` uses: cancel the capture's context (stopping the AF_PACKET read loop), close the writer (flushing and finalizing the PCAPNG file), and publish the terminal status under the capture's mutex. No caller-issued `POST /captures/{id}/stop` is required; `GET /captures/{id}/status` reflects the stopped state and final counters as soon as the timer's `finish` call completes. Because the match is by pointer rather than by id, a stale timer belonging to an earlier capture can never terminate a later capture that happens to reuse the same id (see `TestStaleDurationTimerCannotKillASuccessor`). `Writer.WritePacket` also independently checks `elapsed >= maxDurationSeconds` on every packet it's asked to write (`LimitReasonDurationReached`), so an actively-receiving capture stops just as promptly on the packet path without waiting for the timer.

### Terminal states and stopping reasons

Every capture that reaches a terminal state reports `status` (`completed` or `failed`) and `stoppingReason` via `GET /captures/{id}/status` and the stop response:

| `stoppingReason` | Meaning | `status` |
|---|---|---|
| `user_requested` | An explicit `POST /captures/{id}/stop` (or one with an empty/omitted `reason`) ended the capture. | `completed` |
| `max_duration_reached` | The `maxDurationSeconds` timer, or the writer's own per-packet duration check, fired. | `completed` |
| `max_size_reached` | `bytesWritten >= maxSizeBytes` was reached; the packet that crossed the limit is included in the file. | `completed` |
| `disk_full` | The PCAPNG writer's flush hit `syscall.ENOSPC`, discovered at `Close` (the common case) or occasionally at `WritePacket`. | `failed` |
| `error` | A non-ENOSPC I/O failure mid-capture (kernel-side read error, socket closed, etc.). | `failed` |

`completed` vs. `failed` is decided solely by whether `Writer.Close()` (or the packet-read loop) returned a non-nil error — not by which condition triggered the stop — so a duration- or size-triggered stop that also hits a disk-full flush at `Close` is still reported `failed` / `disk_full`, overriding the reason that started the stop. In every case `Close` runs, and its result is folded into `status`/`stoppingReason`, before the terminal state is published — so any observer that sees a non-`running` status is guaranteed a fully flushed, closed file: `completed` means the file is complete and valid up to the interrupted limit; `failed` / `disk_full` means the file is valid up to whatever was durably flushed before the disk filled, which is not necessarily every packet the capture logically accepted.

## Security Considerations

1. **mTLS-only communication**: All endpoints require mTLS. The sidecar validates the client certificate against the cluster CA. No bearer tokens or API keys are used. Only authenticated clients (the API server, the operator) can reach the sidecar's control endpoints. Serving certificates, keys, and client CA bundles reload on each new TLS handshake after Kubernetes updates the mounted Secret. Each handshake pins one projected Secret generation; invalid or unreadable replacements fail closed and recover after valid material returns. Every certificate in the CA bundle must parse successfully. Session tickets are disabled so resumed sessions cannot bypass current client CA validation; established connections remain open.

2. **File capability isolation**: `CAP_NET_RAW` is granted to the sidecar's binary only, via file capabilities. The game container retains no elevated privileges. This is a structural boundary, not a runtime check.

3. **No privilege escalation in the game container**: The game container's `securityContext` is left unchanged. It cannot escape to gain raw-packet access or any other elevated privileges from the sidecar's presence.

4. **Minimal file access**: The sidecar writes only to `/tmp/captures` and reads only `/etc/tls` for certificates. No other container mounts the capture volume; the captured files are inaccessible within the pod except via the sidecar's own HTTP endpoint.

5. **Disk full handling**: The sidecar detects `ENOSPC` during a PCAPNG flush and stops gracefully, marking the capture `failed` with reason `disk_full` and keeping the partial file downloadable (see "Edge Cases" above). The emptyDir's `sizeLimit` enforces a hard disk bound; the sidecar respects it.

6. **No unbounded resource consumption**: Duration and size limits prevent captures from running forever or consuming unlimited disk. The sidecar's own implementation must use bounded buffers (the AF_PACKET MMap'd buffer is sized by the kernel and the configuration, not unlimited).

7. **Sensitive data in captures**: Captured packets may contain player IP addresses, network timing, game commands, and in-band credentials (session tokens, server passwords). Access control (mTLS + RBAC at the API tier) and time-limited retention (the operator's TTL reconciliation) are the primary mitigations, not redaction or sanitization.

## Implemented since the first release (F-190)

Both items previously listed here as "planned" are implemented; kept as a section (rather than deleted) so a reader following an older link still lands somewhere useful.

### TTL-based Expiry

`NetworkCaptureReconciler` (`operator/internal/controller/networkcapture_controller.go`) reconciles the full Pending → Running → Completed/Failed → Expired lifecycle, including retention: `expireCapture` deletes the sidecar's backing file (best-effort) and the CR once `spec.ttlSecondsAfterFinished` elapses after completion. The API tier still validates and clamps TTL at CRD creation time, as before.

### Dashboard UI

`web/src/components/CaptureWidget.tsx` (a GameServer's Capture tab) and `web/src/routes/tabs/settings/NetworkCapture.tsx` (cluster-wide settings) implement starting, stopping, browsing, downloading, and deleting network captures.

## Testing & Coverage

### Coverage Gate

- **Threshold**: 70% (from `.testcoverage.yml`).
- **Measured against**: package-level aggregate (not per-file).
- **What's covered**: AF_PACKET socket lifecycle, BPF filter compilation, PCAPNG writing with limit enforcement, mTLS validation, HTTP handler routing and response shapes, edge cases (disk full, concurrent captures, invalid filters).
- **Uncovered**: main() process wiring, signal handling, graceful shutdown, and the node worker’s `/proc` scan and `setns` (need a real host and root).

### Test Commands

Run from this repository's root (CI runs the same through Gameplane's shared `go-component.yaml` workflow):

```sh
go test -race ./...
```

### Key Test Cases

- **AF_PACKET**: socket setup, filter application, packet reception, MMap'd buffer semantics.
- **Filter Compilation**: valid filter acceptance, invalid filter rejection with syntax error, and the exact packets each kind of filter records from a fixed set (exclusions, mixed `and`/`or`, long port lists). An empty filter is rejected with HTTP 400 (`filter is required: the control plane must supply the default port filter`) — the sidecar has no empty-filter fallback and never defaults to "no filter"; only the API tier materializes the default port-based filter before calling here (see "Packet Processing" note under Startup Flow and FR-003).
- **PCAPNG Writer**: valid file creation and closure, size-limit auto-stop with clean finalization, duration-limit auto-stop, max-size enforcement (final file <= limit + one packet).
- **mTLS**: valid certificate acceptance, invalid/expired certificate rejection, CA validation.
- **HTTP Handlers**: start/stop/status/file happy paths, 400 on invalid filter, 409 on a concurrent capture, 404 on nonexistent capture, file download with correct headers and Range support.
- **Capture identity**: bound routes, identity mismatches, retained-name reuse, tombstones, restart survival, symlink and root escape (`identity_test.go`); artifact server binding (`artifacts_test.go`).
- **Node worker**: cgroup matching, config limits, result publication only after finalization.
- **Disk Full**: `ENOSPC` detection on the PCAPNG flush, capture marked `failed` with reason `disk_full`, partial file kept downloadable (see "Edge Cases").
- **Concurrent Captures**: second start request on a running capture is rejected 409; only one running capture per sidecar at a time.

## References

- **`contracts/capture-sidecar.md`** — HTTP endpoint contracts (request/response shapes, status codes, error messages).
- **`specs/done_003-network-capture-sidecar/spec.md`** — Feature specification (User Stories US1–US5, Functional Requirements FR-001–FR-012, Success Criteria SC-001–SC-008).
- **`specs/done_003-network-capture-sidecar/data-model.md`** — NetworkCapture CRD design, status shape, lifecycle phases.
- **`operator/internal/controller/gameserver_controller.go`** — pod template injection and ephemeral-container mechanics.
- **`api/internal/handlers/capture.go`** — API-tier start/stop/download/enable/disable handlers that call the sidecar.
- **`gopacket` documentation** — AF_PACKET and PCAPNG format specs.
- **BPF filter syntax** — `man 7 pcap-filter` for the filter expression grammar.
- **PCAPNG format spec** — PCAPNG is not an RFC; the canonical spec is in the libpcap/tcpdump source.
