# Container end-to-end tests

Run from the repository root with Go and a local Linux Docker daemon:

```console
go -C e2e test -race -count=1 -timeout=5m -v ./...
```

The suite builds the application from source using `Dockerfile` once, and uses
Testcontainers to manage isolated containers and networks. No prebuilt application
image, shell script, privileged host ports, or root test runner is required.
Test dependencies live in this module; ordinary `go test ./...` stays Docker-free.

To run the same tests against an existing image, such as a published release,
name it. The suite then builds no application image:

```console
DOORMOUSE_E2E_IMAGE=ghcr.io/darksworm/doormouse:2.2.0 go -C e2e test -race -count=1 -timeout=10m -v ./...
```

These scenarios are covered:

| Scenario | Cases | What a failure catches |
| --- | --- | --- |
| Runtime lifecycle | Default UID 1000; overridden UID 1001 with only `NET_BIND_SERVICE` | Wrong runtime user/account, broken HTTP or raw TCP forwarding on ports 443/993, missing WOL packets, unreadable `0600` keys, failed authenticated SSH shutdown, unclean SIGTERM exit |
| Two interfaces | Backend with an interface on each of two networks; only the second can wake it | Wake stops at the first interface, an interface is never signalled, or a packet goes to the wrong network because an interface's own `broadcast_ip` is ignored |
| Legacy migration | Writable config directory; read-only config file with a key owned by another UID | Wrong migration location/ownership/mode, modified original config, incomplete log fallback, missing startup warning, proxy failing to serve the legacy config |
| Connected client | Raw TCP, a streamed HTTP response and an upgraded HTTP connection, each held longer than two idle checks | A machine suspended under a connected client, a response that is buffered instead of streamed, a broken upgrade, no suspend after the client leaves |
| Client hostname | Request from a named client container with `client_hostname_lookup` on | The request log does not name the client |
| Legacy cycle | Wake and suspend with a legacy config, then with its migrated copy | A migrated copy that does not behave like the original |
| HTTP shutdown | `PUT` that answers 409, configured as the expected status, after a 15 second threshold | Wrong method or status handling, a suspend before the threshold, no suspend |
| Route choice | Unknown host, `preserve_host` on and off, a route that is ready later than its machine | Wrong route or `Host` header, forwarding before the route is ready |
| Failed wake | A machine that never wakes, with routes that are always ready | A client left hanging, magic packets that are not repeated |
| HTTPS | Configured certificate and key | The certificate is not served |
| Stop during a request | `SIGTERM` while a response streams | A cut response, unclean exit |
| Closed TCP client | The client closes while its destination stays silent and open | The connection counts forever and blocks the suspend |
| Half-closed TCP client | The reply comes 100 seconds after the client's last byte | A waiting client treated as gone |
| Silent SSH host | One of two machines accepts the SSH connection and never answers | One stuck shutdown blocks the idle check of every machine |
| Backend connections | 20 requests in a row | Idle backend connections left open |
| Negative threshold | Machines and legacy format | A start with a negative `inactivity_threshold` |
| Capability boundary | Drop all capabilities | Executable starts without its required file capability, or fails for an unrelated reason |

The closed TCP client takes about 80 seconds, because it waits for the default
kernel and keepalive times. Its client runs in a container of its own: a client on
the host can go through Docker's userland proxy, which may hide the disconnect.
Most tests wait more than they compute, so the suite runs 8 at a time unless
`-parallel` says otherwise.

The runtime cases start with different protocols so both HTTP and TCP must wake
the backend. The kernel's privileged-port threshold is explicitly set to 1024
inside each proxy container, preventing Docker defaults from hiding a missing
capability. Idle shutdown is observed on the backend, using the real ten-second
monitor interval; tests do not change production timing or call application
internals. Container logs are attached to failed tests and resources are cleaned
up by Testcontainers and Go test cleanup hooks.

The Go backend fixture implements real HTTP, TCP, UDP and SSH sockets. It wakes
only on the magic packet for its own MAC, and counts every well-formed magic
packet by MAC and by the address it arrived on. It accepts only the test's
public key, and records an SSH `suspend` request as a transition to asleep. This verifies the application's
network behavior; physical NIC wake support and LAN broadcast delivery remain
deployment checks.

Pure configuration and SSH-path edge cases stay in the application unit tests.
