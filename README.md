<h1 align="center">
  <img src="assets/doormouse.svg" alt="doormouse" width="400">
</h1>

<p align="center">
  <strong>A reverse proxy that wakes sleeping servers with Wake-on-LAN when someone knocks.</strong>
</p>

Most homelabs grow one machine that costs real money to run: a NAS with a stack
of spinning disks, a box with a GPU in it for LLM inference or transcoding, an
old workstation kept around for backups. You need it a few hours a day. It draws
power for all twenty-four. Turning it off saves that power, but then the services
on it are gone exactly when you want them.

doormouse closes that gap. Run it on the small machine you already keep on all
the time — a Raspberry Pi, a mini PC, whatever hosts your lighter services — and
put it in front of the expensive one. When a request arrives for a sleeping
machine, doormouse sends a Wake-on-LAN magic packet, waits for the host to boot,
and forwards the request. The client sees one slow response instead of a
connection error. Once the machine has been idle long enough, doormouse suspends
it again.

It handles HTTP and raw TCP, so the same proxy can front a web app and `ssh`. A
few things it fronts well:

- **A NAS** serving photos, media or backups in bursts, idle the rest of the day.
- **A GPU box** for local LLMs or transcoding, awake only while you are asking it
  something.
- **A game server** that sleeps until the first player connects.
- **A build or CI machine** you hit a handful of times a week.

## Requirements

- **A target host with Wake-on-LAN enabled.** Most wired NICs support it, but it
  is usually off by default in the BIOS and sometimes in the OS as well.
- **An always-on host to run doormouse.** A Raspberry Pi is enough.
- **Both hosts in the same broadcast domain.** Magic packets do not route.

> [!NOTE]
> "Sleep" is whatever your `shutdown_command` does, so suspend, hibernate and
> full poweroff all work. Poweroff wakes the most reliably. Suspend is faster but
> some boards will not resume from it. Test yours before you depend on it.

## Quick start

Write `config.toml`:

```toml
port = ":8080"
timeout = "1m"
poll_interval = "5s"
health_check_interval = "30s"
health_cache_duration = "10s"

[[machines]]
name = "nas"
mac_address = "7c:8b:ad:da:be:51"
broadcast_ip = "10.0.0.255"
health_check = "tcp://nas.local:22"
inactivity_threshold = "1h"

ssh_host = "nas.local:22"
ssh_user = "doormouse"
ssh_key_path = "/app/ssh_key"
shutdown_command = "sudo systemctl suspend"

[[routes]]
machine = "nas"
hostname = "photos.example.com"
destination = "http://nas.local:2283"
```

Then bring it up:

```yaml
services:
  doormouse:
    image: ghcr.io/darksworm/doormouse:latest
    network_mode: host
    restart: unless-stopped
    volumes:
      - ./config.toml:/app/config.toml
      - ./ssh_key:/app/ssh_key
```

```bash
docker compose up -d
```

> [!NOTE]
> doormouse runs in the container as UID 1000, the first user on most Linux
> hosts. A `0600` key owned by you is therefore readable as it is. If `id -u`
> says you are not 1000, either `chown 1000:1000 ssh_key` or set `user:` on the
> service to your own IDs from `id -u` and `id -g`. doormouse warns at startup if
> it cannot read the key.

Point `photos.example.com` at the doormouse host, then open
`http://photos.example.com:8080`. The NAS wakes.

> [!IMPORTANT]
> Host networking is required. Wake-on-LAN needs to broadcast, which Docker's
> default bridge network will not carry.
>
> Because host networking does not remap ports, the proxy is reachable on
> whatever `port` says. Set `port = ":80"` if you want the URL without a port, or
> put doormouse behind a [front proxy](#front-proxy) that terminates TLS.

## How it works

1. A request arrives for a configured hostname or listen port.
2. doormouse checks cached machine health. If the host is up, it forwards
   immediately.
3. Otherwise it owns a wake: one health check first (a stale cache is not proof
   it is down), then a burst of magic packets, then a health check once the
   machine has had time to boot, repeating until the host answers or the wake
   timeout expires. The wake outlives the request that triggered it.
4. It then waits for the *route* to be ready, which is a separate check.
5. It forwards the request and streams the response back.
6. When no route has seen traffic for `inactivity_threshold` and no connection is
   open, it runs the shutdown command.

## Machines and routes

A **machine** is a host. doormouse wakes and suspends it as one unit.

A **route** is one way in to that machine. One machine can carry many routes: a
NAS might serve photos, files and `ssh`. That is one machine and three routes.
Traffic on any route keeps the whole machine awake.

### Route types

A route is reached one way or the other, never both.

| | Matched on | `destination` | Shares `port` |
|---|---|---|---|
| **HTTP** | `hostname` (Host header) | `http://nas.local:2283` | Yes |
| **TCP** | `listen_port` (own socket) | `nas.local:22` | No |

HTTP routes multiplex on the Host header, so any number of them share one port.
Raw TCP carries no such header. Each TCP route therefore needs its own listener.

```toml
# HTTP route, matched on the Host header.
[[routes]]
machine = "nas"
hostname = "photos.example.com"
destination = "http://nas.local:2283"

# TCP route, own port: ssh -p 2222 you@doormouse-host
[[routes]]
machine = "nas"
listen_port = 2222
destination = "nas.local:22"
```

TCP connections are spliced byte for byte. The upstream host key reaches your
client unmodified, so there is no man-in-the-middle and no key substitution.

> [!NOTE]
> Your client still sees a different address. It connects to
> `doormouse-host:2222`, not `nas.local:22`, so OpenSSH looks up a different
> `known_hosts` entry and prompts on first use. To keep one entry for both paths,
> set `HostKeyAlias`:
>
> ```text
> Host nas-via-doormouse
>     HostName doormouse-host
>     Port 2222
>     HostKeyAlias nas.local
> ```

> [!WARNING]
> A TCP route is a new way in to that service. The example above exposes the
> NAS's `sshd` on every interface the doormouse host listens on. Authentication
> is unaffected, since `sshd` still authenticates every connection. But a service
> that was previously reachable only from your LAN now depends on where you run
> the proxy. Bind it somewhere you trust.

### Machines with several interfaces

Some machines can be woken through more than one network interface: two wired
ports, or a wired port plus Wi-Fi. doormouse cannot tell which one will work
right now, so list them all. Every wake sends a magic packet to each interface.

```toml
[[machines]]
name = "nas"
broadcast_ip = "10.0.0.255"
health_check = "tcp://nas.local:22"

[[machines.interfaces]]
mac_address = "7c:8b:ad:da:be:51"

# Wi-Fi, on another subnet.
[[machines.interfaces]]
mac_address = "7c:8b:ad:da:be:52"
broadcast_ip = "10.0.20.255"
```

An interface uses the machine's `broadcast_ip` unless it sets its own. Use
`[[machines.interfaces]]` in place of the machine's `mac_address`, not next to
it. A machine with one interface can keep the plain `mac_address` form.

Put the `[[machines.interfaces]]` blocks below the machine's other keys. TOML
reads any key that follows one as part of that interface.

The wake carries on as long as one packet goes out. An interface that cannot be
reached is logged and skipped.

> [!NOTE]
> A second `broadcast_ip` only helps if the doormouse host can reach that
> subnet. Magic packets do not route, so it needs an interface there too.
> Waking over Wi-Fi also depends on the card. Many only wake from suspend, not
> from poweroff. Test yours before you depend on it.

## Names and DNS

doormouse deals with two kinds of name, resolved in two different places.

**A route's `hostname` is what the client asks for.** It has to resolve to the
doormouse host. Not to the machine you want woken, which is asleep and cannot
answer.

**A route's `destination` is what doormouse dials.** It resolves on the doormouse
host, on your LAN.

So `photos.example.com` points at your Raspberry Pi, and doormouse forwards to
`nas.local:2283` behind it.

### Pointing a hostname at doormouse

Use whichever you already run:

- **A local DNS server**, such as Pi-hole, AdGuard Home, dnsmasq or your router.
  Add an A record for the hostname with the doormouse host's IP. A wildcard like
  `*.home.example.com` saves you a record per route.
- **`/etc/hosts` on one client.** Enough to try it out, tedious past that.
- **Public DNS**, if you own the domain. Point the A record at the doormouse host.

TCP routes are matched on a port, not a name, so any name that reaches the
doormouse host will do, including the bare IP.

> [!WARNING]
> A public A record holding a private address such as `10.0.0.5` is dropped by
> some resolvers as DNS rebinding. Use a local override instead.

### Names on the far side

`destination` and `health_check` have to resolve while the machine is asleep. A
name that only exists while the host is up cannot be used to wake it. Give the
machine a DHCP reservation and a static DNS entry, or write the IP straight into
the config.

### Names on the near side

By default doormouse logs only the client's IP. Set `client_hostname_lookup =
true` to also log the client's hostname. doormouse gets it with a reverse-DNS
(PTR) lookup, so the request log shows which machine or service sent the
traffic.

Lookups are best-effort and cached: hits for 30 minutes, failures for 2.
Concurrent requests from the same uncached IP share one lookup.

> [!WARNING]
> The lookup is synchronous. On a cache miss, doormouse waits up to one second
> for it before it logs the request and forwards it. That is why the setting is
> opt-in. Leave it off if your network has no PTR records or slow DNS.
## Liveness and readiness

There are two `health_check` fields and they answer different questions.

**`machines[].health_check` is liveness: is the host up?** It drives Wake-on-LAN
and the wake wait. Point it at something that is always running:

```toml
health_check = "tcp://nas.local:22"
```

Do not point it at a single application. If that application crashes, doormouse
concludes the host is down and fires magic packets at a machine that is already
awake.

**`routes[].health_check` is readiness: can this route serve?** It gates
forwarding for that route alone. It defaults to dialling `destination`, inferring
`:80` or `:443` from the URL scheme when the port is implicit.

Point it at a real health endpoint when a service takes noticeably longer to come
up than the host does:

```toml
health_check = "http://nas.local:2283/api/server/ping"
```

Otherwise a successful wake still yields a 502, because the host is up but the
service is not yet listening.

Three forms are accepted: `tcp://host:port`, `http://...` and `https://...`.

> [!NOTE]
> Readiness is polled only while the machine is live. A machine that sleeps all
> day therefore generates no per-route traffic.

## Wake strategy

Waking a machine is a race against a boot, not against a request. doormouse
runs each wake as one background operation per machine:

- Before a single packet is sent, doormouse checks health once. A health entry
  that has simply gone stale is not proof the machine is down, and an awake
  machine is confirmed without any magic packets or startup wait.
- If that check fails, a burst of `wol_burst_count` magic packets (default 3,
  500ms apart) is sent - every packet to every interface the machine lists -
  then doormouse waits `startup_time` before the next health check - a machine
  that was just woken cannot answer one yet. The first burst is also the
  fail-fast gate: if no packet could be sent to any interface, waiting cannot
  help and the wake fails at once. A later burst that fails to send is logged
  and the wait goes on - packets already delivered may still boot the machine.
- After that, each cycle re-sends the burst and waits again. The first check
  after the burst always waits `startup_time`; `wake_health_check_interval`
  then pins every later wait to a fixed value - a new burst goes out before
  each wait, so it is not a check interval. Without it the wait halves each
  cycle (30s, 15s, 7.5s, ... down to 500ms) so the boot is spotted quickly.
  With `startup_time = "30s"` and `wake_health_check_interval = "2s"` the
  first check waits 30s and every later one waits 2s.
- The whole wake is bounded by `wake_timeout` (default: the global `timeout`),
  independent of any client's deadline. Health probes die with that budget, no
  burst starts once it is spent, and a quiet period that would run past the
  deadline is cut short once, so a check can still land in time.
- The wake is owned by the proxy, not by the request that triggered it: clients
  that time out or disconnect stop waiting, but the wake keeps running, the
  machine still gets confirmed, and later requests join the in-flight wake
  instead of firing another burst.

```toml
startup_time = "30s"   # global quiet period before the first health check; it
                       # starts after the first burst's last packet. An explicit
                       # quiet period + burst must fit strictly inside each
                       # machine's effective wake budget (its wake_timeout when
                       # set, otherwise the global timeout) - anything else is
                       # rejected. Omit it and the default is derived from the
                       # tightest wake budget, leaving room for the burst; a
                       # budget too tight for burst + quiet period adapts at
                       # wake time instead of being rejected.

[[machines]]
name = "nas"
wol_burst_count = 3            # 1-10; some NICs and switches drop a lone packet
#wake_timeout = "2m"           # per-machine boot budget (default: global timeout)
#wake_health_check_interval = "2s"  # fixed delay between the checks after the first one: the first
                       # post-burst check still waits startup_time (30s above, not 2s).
                       # A new burst goes out before every wait, and its packets add ~1s.
                       # Clamped to >= 500ms. Default: adaptive halving of startup_time.
```

## Idle shutdown

```toml
inactivity_threshold = "1h"
```

doormouse suspends a machine when both conditions hold:

- No route has seen traffic for `inactivity_threshold`.
- No forwarded connection is still open.

The second condition matters. An `ssh` session is idle by nature, and a large
upload can outlast the threshold. Neither should be cut off mid-flight.

A raw TCP client can disconnect while its destination keeps the connection open.
On Linux, doormouse notices this within a few minutes and stops counting the
connection. On other systems it counts until the destination closes it.

Omit the field, or set `"0s"`, to never shut the machine down. doormouse refuses
to start with a negative value.

> [!TIP]
> An open `ssh` session holds the machine awake even while nothing is typed, so a
> forgotten terminal keeps it up all night. Let `sshd` close idle sessions itself
> and the threshold can do its job. In `sshd_config` on the target:
>
> ```text
> ChannelTimeout *=10m
> UnusedConnectionTimeout 1m
> ```
>
> Requires OpenSSH 9.3 or newer.

## Shutdown mechanisms

Configure exactly one per machine.

**Over SSH:**

```toml
ssh_host = "nas.local:22"
ssh_user = "doormouse"
ssh_key_path = "/app/ssh_key"
shutdown_command = "sudo systemctl suspend"
```

The key has to be readable by the user doormouse runs as, which in the container
is UID 1000. doormouse checks the key at startup and warns if it cannot open it,
because the key itself is only used much later, when the machine goes idle.

Connecting may take 10 seconds, and logging in and starting the command 30 more.
A command that has started has no time limit.

**Over HTTP:**

```toml
shutdown_http_url = "http://nas.local/api/shutdown"
shutdown_http_method = "POST"   # optional, defaults to POST
shutdown_http_ok_status = 202   # optional, defaults to any 2xx
```

## Timeouts

`timeout` is the wake wait. It limits the wait for a machine to wake, and then
separately the wait for a route to become ready. It does not limit the request
itself. Five other settings limit the HTTP connection and the request. All are
optional. They go at the top level of `config.toml`, next to `timeout`. These
are the defaults:

```toml
request_header_timeout  = "30s"
response_header_timeout = "1m"
server_read_timeout     = "10m"
server_write_timeout    = "10m"
server_idle_timeout     = "120s"
```

| Setting | What it limits | When it runs out |
| --- | --- | --- |
| `request_header_timeout` | Reading the client's request headers. | doormouse closes the connection. |
| `response_header_timeout` | The wait for the backend's response headers, after doormouse has sent it the whole request. | The client gets `502 Bad Gateway`. |
| `server_read_timeout` | Reading the whole request, body included. The clock starts when the request starts to arrive. | The upload fails. |
| `server_write_timeout` | The whole response. The clock starts when the request headers are read. | doormouse closes the connection, even in the middle of a response. |
| `server_idle_timeout` | The wait for the next request on a keep-alive connection. | doormouse closes the idle connection. |

To turn one off:

- `response_header_timeout`, `server_read_timeout` and `server_write_timeout`:
  set `"0"`.
- `request_header_timeout` and `server_idle_timeout`: set a negative value,
  such as `"-1s"`. A `"0"` here falls back to `server_read_timeout`, so it
  turns the timeout off only when `server_read_timeout` is `"0"` too.

With `ssl_certificate` set, clients can use HTTP/2. There the read and write
timeouts end only the one request, not the whole connection.

If `response_header_timeout` is `"0"` and the backend stays silent, an HTTP/1.1
client can wait with no time limit. There, `server_write_timeout` takes effect
only when doormouse writes to the client, and a silent backend gives it nothing
to write. Over HTTP/2, `server_write_timeout` still ends the request on time.

TCP routes do not use these settings. Once a TCP connection is through, its
bytes flow with no time limit.

### Long responses and streams

`server_write_timeout` is a deadline, not an idle timer. Its clock starts when
doormouse has read the request headers, so the wake wait counts against it.
That wait can take up to `timeout` for the machine, and then up to `timeout`
again for the route.
Each wait can last longer than `timeout`. doormouse looks at the timer only
between health checks, and each check can take up to 5 seconds. If checks take
longer than `poll_interval`, more than one can run after `timeout` has passed.
The route wait also starts with one check before its timer starts.

When `server_write_timeout` runs out, doormouse cuts the response off, even
while data is still flowing. With the default of 10 minutes, these end early:

- **Server-Sent Events (SSE) streams**, such as live status feeds. Most clients
  reconnect, so you see a reconnect every 10 minutes.
- **Streamed LLM responses** and other long generations.
- **Large downloads** over a slow link.

To allow them, raise `server_write_timeout` or set it to `"0"`. The setting
is global, so it applies to every HTTP route. Uploads work the same way with
`server_read_timeout`: a large upload must finish before it runs out, wake
time included.

A backend that thinks for a long time before it answers needs two changes.
Raise `response_header_timeout` above its thinking time, or doormouse returns
`502`. Also keep `server_write_timeout` above that time, or the client gets a
closed connection and no response at all:

```toml
response_header_timeout = "5m"   # the backend may think for 5 minutes
server_write_timeout    = "30m"  # the whole response, wake included
```

WebSockets are not affected. After a connection upgrades to a WebSocket, the
server timeouts no longer apply to it. It stays open for as long as both ends
keep it open. If a WebSocket fails at once instead, see
[Apps that check `Origin`](#apps-that-check-origin).

## Front proxy

doormouse does one job. It wakes machines when traffic arrives and puts them to
sleep when it stops. Everything else is left to a reverse proxy in front of it,
such as nginx, Caddy or Traefik. That covers TLS, authentication, rate limits,
compression and caching. This is the recommended setup:

```text
client -> front proxy (TLS, auth, cache, ...) -> doormouse -> machine
```

Two settings matter on the front proxy:

- **Pass the `Host` header through.** doormouse picks the route from it.
- **Wait longer than doormouse's `timeout`.** The first request after a sleep
  waits for the machine to boot. nginx gives up after 60 seconds by default, so
  raise `proxy_read_timeout` if your `timeout` is longer than that.

### Caching static content

Some content does not need the machine at all: static assets, a landing page, a
model list. A caching front proxy can serve it while the machine sleeps. With
nginx:

```nginx
proxy_cache_path /var/cache/nginx/doormouse keys_zone=doormouse:10m
                 max_size=1g inactive=30d;

server {
    listen 80;
    server_name files.home.com;

    location / {
        proxy_pass http://doormouse-host:8080;
        proxy_set_header Host $host;
        proxy_read_timeout 90s;
    }

    location /assets/ {
        proxy_pass http://doormouse-host:8080;
        proxy_set_header Host $host;
        proxy_read_timeout 90s;

        proxy_cache doormouse;
        proxy_cache_valid 200 1d;
        proxy_cache_use_stale error timeout updating http_502 http_503 http_504;
        proxy_cache_background_update on;
        proxy_cache_lock on;

        # Keep logged-in requests out of the cache.
        proxy_no_cache $http_authorization $http_cookie;
        proxy_cache_bypass $http_authorization $http_cookie;
    }
}
```

What happens to a request under `/assets/`:

| Cache state | Response | Machine |
| --- | --- | --- |
| Fresh | Served from the cache. doormouse never sees the request. | Stays asleep. |
| Stale | Served from the cache at once. nginx then refreshes it in the background. | Woken by the refresh. |
| Missing | Sent through doormouse, as usual. | Woken. |

So `proxy_cache_valid` is how long an asset can be served without waking the
machine. Set `inactive` at least that long. nginx deletes entries nobody has
asked for within `inactive`, even fresh ones, and the default is only 10
minutes.

nginx follows the backend's `Cache-Control` and `Expires` headers over
`proxy_cache_valid`. By default it also skips responses that set a cookie. Any
proxy that can serve stale content while it refreshes, such as Varnish, works
the same way.

### A proxy behind doormouse

The machine you wake may run its own reverse proxy. It picks a service by the
`Host` header, and listens on one port for all of them:

```text
client -> front proxy -> doormouse -> proxy on the machine -> service
```

By default doormouse sets `Host` to the host in `destination`. Here that is the
machine's address, so the proxy on the machine cannot tell which service you
want. Set `preserve_host` on the route to pass the client's `Host` through
instead:

```toml
[[routes]]
machine = "server"
hostname = "models.home.com"
destination = "http://192.168.1.230"
preserve_host = true
```

Now `destination` needs no service port. The proxy on the machine handles that.

The route's readiness check sends the same `Host`, so it reaches the right
service too. The default check only dials port 80. That passes as soon as the
proxy on the machine is up, even if the service behind it is still starting. Give
the route an HTTP `health_check` to wait for the service itself:

```toml
health_check = "http://192.168.1.230/health"
```

`preserve_host` works on HTTP routes only. A TCP route has no `Host` header.

> [!NOTE]
> `preserve_host` changes the `Host` header only. With an `https://`
> destination or health check, the TLS name still comes from the URL. So the
> proxy on the machine must accept that name, or use plain `http://` on the LAN.

## Apps that check `Origin`

Some apps accept a WebSocket only when the browser's `Origin` header matches
the `Host` header they receive. Some apps check form posts the same way, to
block cross-site requests. Go apps that use `gorilla/websocket` do this by
default.

By default, doormouse sets `Host` to the host in `destination`, but it passes
`Origin` through unchanged. So the app sees `Origin: https://app.home.com`
next to `Host: 192.168.1.230:9004`, and it rejects the socket. The page loads,
but its live parts fail.

Either of these fixes it:

- **Set `preserve_host = true` on the route.** The app then gets the `Host`
  that the browser sent, and it matches `Origin`. This works with a direct
  service port too, so `destination` can keep its port:

  ```toml
  [[routes]]
  machine = "server"
  hostname = "app.home.com"
  destination = "http://192.168.1.230:9004"
  preserve_host = true
  ```

  If the app also checks `Host` against a list of allowed hosts, add the
  public hostname to that list. A [front proxy](#front-proxy) must pass the
  client's `Host` through.
- **Add the public origin, such as `https://app.home.com`, to the app's allowed
  origins**, if the app has that setting.

## Config validation

doormouse validates the config at startup and refuses to run on a bad one, rather
than starting and misbehaving later. It rejects:

- **A machine with no `health_check`.** Every check would fail, the machine would
  look permanently dead, and every request would try to wake it.
- **A `destination` that cannot work.** TCP routes need `host:port`. HTTP routes
  need an absolute `http://` or `https://` URL. A schemeless value such as
  `nas.local:2283` parses as a URL scheme named `nas.local` and would otherwise
  502 every request with nothing in the logs.
- **`preserve_host` on a TCP route.** Raw TCP has no `Host` header to keep.
- **A `health_check` the checker cannot dispatch on.** It must start with
  `tcp://`, `http://` or `https://`.
- **A `mac_address` that is not a MAC address.** The typo would otherwise show
  up only when the machine fails to wake.
- **A machine with both `mac_address` and `[[machines.interfaces]]`**, or an
  interface with no `mac_address` or no `broadcast_ip` to use.
- **Any unrecognised key.** Typos used to decode silently to a zero value, which
  is the usual route to a missing health check.

> [!CAUTION]
> The last rule can break an upgrade. A config carrying a key from an older
> version will now fail to start. Read the error, drop the key, restart.

## Signals

`SIGINT` and `SIGTERM` trigger a graceful shutdown. doormouse stops accepting,
gives in-flight HTTP requests up to 15 seconds to finish, closes the TCP
listeners and exits 0. In-flight TCP connections are dropped rather than drained,
so a forwarded `ssh` session ends when the proxy stops.

## Migrating from `[[targets]]`

Early versions used one `[[targets]]` block per server. That format still loads,
but it will be removed in a future release.

On startup doormouse translates an old config, logs what it did, and writes the
result beside the original as `<name>.migrated.toml`. Review that file, then swap
it in. Your original is never modified, since it is often bind-mounted read-only
or checked into a config repo.

A config may use one format or the other, never both.

For migration output on the host, create a config directory before starting
Compose and copy your existing config into it:

```bash
mkdir -p conf
cp config.toml conf/config.toml
```

Mount that directory in place of the single config file:

```yaml
volumes:
  - ./conf:/app
  - ./ssh_key:/app/ssh_key:ro
```

The directory must be writable and the config readable by the container user.
If your host UID is 1000, files created by the commands above already have the
right owner. Otherwise, set `user: "<UID>:<GID>"` on the service, replacing the
placeholders with `id -u` and `id -g`. Alternatively, use
`sudo chown 1000:1000 conf conf/config.toml` and ensure the directory has owner
write permission. The migrated file is mode `0600`, owned by the container UID;
using your own UID lets you read and replace it without `sudo`.

With the quick-start single-file mount, `/app` is not writable by the container
user. doormouse logs the complete migrated config instead; retrieve it with
`docker compose logs doormouse`. The same fallback applies if a mounted config
directory is read-only or lacks write permission.

## Container images

Every release publishes an image to `ghcr.io/darksworm/doormouse`, built for
`linux/amd64` and `linux/arm64`. Four tags point at it:

| Tag | Points at |
| --- | --- |
| `0.4.1` | that exact release, and never moves |
| `0.4` | the newest patch in the 0.4 line |
| `0` | the newest release in the 0.x line |
| `latest` | the newest release |

`latest` is fine for trying doormouse out. Once it is proxying something you
care about, pin the exact version or the minor line, so an upgrade happens when
you choose it.

The image runs as UID 1000, not root, so anything you mount in has to be readable
by that user. On most Linux hosts you are 1000 already. If not, `chown 1000:1000`
the file or set `user:` on the service to your own IDs.

Ports below 1024 still work, because the binary carries the
`CAP_NET_BIND_SERVICE` capability that Docker grants by default. If you drop
capabilities, keep that one or doormouse will not start.

The file capability cannot grant privileges when `no-new-privileges` is enabled
(see the [kernel documentation](https://www.kernel.org/doc/html/latest/userspace-api/no_new_privs.html)).
For that setup, use ports at or above 1024, or arrange for the runtime to grant
`NET_BIND_SERVICE` to the process before execution. This also applies to
Kubernetes configurations with
[`allowPrivilegeEscalation: false`](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/).

Images up to and including 1.0.0 ran as root, so check both of those when you
upgrade past it.

## Building from source

```bash
go build -o doormouse .
go test -race ./...
```

The [container end-to-end suite](e2e/README.md) checks the release image's
wake/proxy/SSH-shutdown lifecycle, runtime permissions, and config migration:

```bash
go -C e2e test -race -count=1 -timeout=5m -v ./...
```

To build a local container image, only Docker is required:

```bash
docker build -t doormouse:local .
```

The multi-stage `Dockerfile` compiles Go inside Docker and packages the binary
in the same non-root runtime used for releases. No host Go installation is needed.
With Docker Buildx, `docker buildx bake` also builds and loads `doormouse:local`.

To check both release architectures (amd64 and arm64), configure QEMU/binfmt
emulation for the runtime image's build steps, then run:

```bash
docker buildx bake release --set release.output=type=cacheonly
```

The release workflow uses that same Bake target to publish version, minor,
major, and `latest` tags to GHCR. The GitHub release stays a draft until the
images have been pushed successfully.

## Similar projects

- [traefik-wol](https://github.com/MarkusJx/traefik-wol), a Traefik plugin.
- [caddy-wol](https://github.com/dulli/caddy-wol), a Caddy plugin.

Prefer those if you already run Traefik or Caddy. doormouse runs standalone and
also forwards raw TCP.

## Contributing

Pull requests welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for setup and
commit conventions.

Docs aim for a Flesch-Kincaid grade of 9 or below. Many readers do not speak
English as a first language, so short sentences and plain phrasing help. Keep
the technical vocabulary, though: `liveness`, `Host header` and `broadcast
domain` are shorter and clearer than talking around them.
