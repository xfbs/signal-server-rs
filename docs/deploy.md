# Deploying

This guide covers running signal-server-rs on a single machine, either from a
container image or from a binary built with Cargo. The server stores
everything in one SQLite database and one directory of files, and expects a
reverse proxy in front of it to terminate TLS.

## Building

### Container image

Build the image from the repository root with Docker or Podman:

```sh
docker build -t signal-server-rs .
```

The image runs as an unprivileged user and keeps its configuration file and
data in the `/data` volume.

### Binary

Building needs a current stable Rust toolchain and `protoc`, the protobuf
compiler, which libsignal uses at build time. On Debian or Ubuntu, install it
with `apt install protobuf-compiler`.

```sh
cargo build --release --locked --package signal-server-rs
```

The binary is `target/release/signal-server-rs`. It links SQLite statically
and has no other runtime dependencies.

## Configuration

The `init` command generates the server secrets and writes a new
configuration file. It refuses to overwrite an existing one.

```sh
signal-server-rs --config config.toml init --data-dir data --listen 127.0.0.1:8080
```

With the container image, write the configuration into the volume and listen
on all interfaces inside the container:

```sh
docker run --rm -v signal-data:/data signal-server-rs init --listen 0.0.0.0:8080
```

The configuration file holds the server's private keys. Keep it private and
back it up. If it is lost, existing clients can no longer use the server.

The file has these settings:

| Setting | Default | Meaning |
|---|---|---|
| `listen` | `127.0.0.1:8080` | Address the HTTP server listens on. |
| `public_url` | `http://` and the listen address | URL under which clients reach the server, used in attachment upload links. Set it to the public address of the reverse proxy. |
| `data_dir` | none | Directory holding the database and stored files. |
| `client_ip_header` | none | Header in which the reverse proxy passes the client address, such as `X-Forwarded-For`. Used for limits by IP address. Only set it behind a proxy that sets the header. |
| `[verification]` | `mode = "admin"` | How phone numbers are verified, see below. |
| `[remote_config]` | built-in defaults | Remote configuration entries for clients, by name. |
| `[rate_limits]` | reference server limits | Rate limits that differ from the defaults, by name. |
| `[secrets]` | generated | Server private keys. |

A rate limit has a capacity and the time to regain one permit:

```toml
[rate_limits]
messages = { capacity = 60, regeneration = "1s" }
```

The limit names are listed in `crates/server/src/limits.rs`.

## Verifying phone numbers

The server does not send SMS or make voice calls. Instead, the
`[verification]` section decides which codes it accepts:

- `mode = "admin"` generates a random code for each verification session. The
  administrator lists waiting codes with `signal-server-rs verification-codes`
  and passes them on to users.
- `mode = "fixed"` with `code = "123456"` accepts the same code for everyone.
  Anyone who knows the code can register any phone number.
- `mode = "any"` accepts every code, which is only suitable for development.

## Running

Start the server with the `serve` command, which is also the default command
of the container image:

```sh
signal-server-rs --config config.toml serve
docker run -d --name signal -v signal-data:/data -p 127.0.0.1:8080:8080 signal-server-rs
```

The server stops gracefully on Ctrl-C and on SIGTERM. Set `RUST_LOG`, for
example to `debug`, to change how much it logs. `GET /health` answers with
200 when the server and its database work.

## Reverse proxy

Clients only talk to the server over HTTPS, so a reverse proxy has to
terminate TLS and forward requests, including WebSocket upgrades on
`/v1/websocket/`. With Caddy, this is enough:

```
signal.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

With nginx, forward the upgrade headers and allow large uploads:

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_read_timeout 1h;
    client_max_body_size 110m;
}
```

Then set `public_url` to the proxy's address, such as
`https://signal.example.com`, and `client_ip_header` to `X-Forwarded-For`.

## Calls

Devices in a one-to-one call connect to each other directly when they can.
When they cannot, for example because both are behind restrictive NATs, they
relay the call through a TURN server. The server does not run one itself, but
hands out short-lived credentials for one you run, such as coturn. Configure
coturn with a shared secret:

```
use-auth-secret
static-auth-secret=SECRET
realm=turn.example.com
```

Then give the server the same secret and the TURN server's URLs:

```toml
[turn]
secret = "SECRET"
urls = ["turn:turn.example.com:3478", "turn:turn.example.com:3478?transport=tcp"]
```

A random secret, such as one from `openssl rand -hex 32`, works. Credentials
are valid for a day, which `ttl` changes, for example `ttl = "12h"`. Clients
that cannot resolve the TURN server's hostname use `urls_with_ips`, the same
URLs with IP addresses, together with `hostname`. Without a `[turn]` section,
clients get no relays.

Group calls need a calling server, which is not available.

## Clients

Signal clients have the address and keys of the Signal service built in, so
they have to be built with this server's URL and public values instead. The
`public-values` command prints them:

```sh
signal-server-rs --config config.toml public-values
```

It prints the zkgroup server public parameters, the calling server public
parameters and the sealed sender trust root. These never change unless the
secrets in the configuration file change.

Contact discovery and push notifications are not available yet. Without
contact discovery, clients cannot find accounts by phone number, but they can
find them by username or username link. Without push notifications, clients
receive messages over a WebSocket they keep open. The Android client does this
when Google Play Services are missing, while iOS clients rely on push
notifications.

## Administration

The `accounts` commands work on the database directly, so they also work while
the server is stopped:

```sh
signal-server-rs accounts list
signal-server-rs accounts show +14155550100
signal-server-rs accounts unlock +14155550100
signal-server-rs accounts delete +14155550100 --yes
```

An account with a registration lock can only be registered again with the
lock token, which clients derive from the user's PIN, until none of its
devices has been seen for a week. Clients normally recover the token through
Signal's secure value recovery service, which this server does not provide.
A user who lost all devices can wait for the lock to expire, or the
administrator can remove it with `accounts unlock`.

With the container image, run them in the running container:

```sh
docker exec signal signal-server-rs accounts list
```

## Backups

Back up the configuration file and the data directory. The database runs in
WAL mode, so copying its file while the server runs can give an inconsistent
copy. Either stop the server first, or take a consistent copy with SQLite:

```sh
sqlite3 data/db.sqlite ".backup backup.sqlite"
```
