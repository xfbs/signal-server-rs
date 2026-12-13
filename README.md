# signal-server-rs

A self-hostable server for Signal clients, written in Rust.

The upstream [Signal-Server](https://github.com/signalapp/Signal-Server) is
built to scale across many machines and relies on secure enclaves and cloud
services. This server is built to be easy to run and to understand instead. It
runs as a single process, stores its data in SQLite and on the local disk, and
speaks the same protocol as the upstream server, so libsignal clients can use
it.

## Status

Registration, linked devices, messaging, sealed sender, profiles,
attachments, groups, encrypted storage, usernames and changing phone numbers
work. Contact discovery and push notifications are missing, and clients have
to be built with this server's address and public keys.
[docs/routes.md](docs/routes.md) lists every upstream route and whether this
server supports it.

## Usage

```sh
cargo build --release
target/release/signal-server-rs init
target/release/signal-server-rs serve
```

[docs/deploy.md](docs/deploy.md) explains configuration, the container image,
running behind a reverse proxy and administration.

## Development

The workspace has three crates:

- `crates/server` is the server.
- `crates/proto` holds the protobuf definitions shared with clients.
- `crates/testclient` is a scripted client built on libsignal, used for end to
  end tests.

Run the tests with `cargo test --workspace`. Building needs `protoc`.

## License

[AGPL-3.0-only](LICENSE), the same as libsignal and the upstream server.
