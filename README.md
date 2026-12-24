# Tailbone

Tailscale for small devices.

A `no_std` Tailscale/Headscale node that runs on microcontrollers. It handles the
control plane, DERP, DISCO, STUN and WireGuard, and plugs into `smoltcp` so the
device gets a normal IP interface on the tailnet. WireGuard itself comes from
[`wg-rs`](https://github.com/umi-eng/wg-rs).

## Crates

- `crates/tailbone-proto`: Tailscale protocols. Control netmap parsing, Noise,
  DERP, DISCO, STUN, keys and peer tables. Sans-I/O and allocator-free by
  default.
- `crates/tailbone-client`: async control client, DERP client, magic DNS router
  and noise stream.
- `crates/tailbone-smoltcp`: glues the client to `smoltcp` and `wg-smoltcp`.
  `TailboneNode` is the main entry point.
- `crates/tailbone-json`: small pull reader and push writer for control protocol
  messages.

## Examples

`examples/std-smoltcp` logs in to a Headscale server and exposes a node on the
host.

```sh
cargo run -p std-smoltcp -- <control_url> <preauth_key> <hostname> [echo_port] [ping_ip:port]
```

`examples/esp32c3-embassy` is a full node for the ESP32-C3 over Wi-Fi, using
Embassy, `embedded-tls` and alloc-backed peer tables. It answers ICMP
echo, serves HTTP on port 80 and echoes UDP on port 7777. It is outside the
workspace because of the ESP toolchain and target.

## Testing

```sh
cargo test --workspace
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo +nightly-2026-11-02 fmt --all --check
```

The integration tests in `crates/tailbone-smoltcp` spin up a local Headscale
instance. The control server, DERP and DISCO paths are exercised against it.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this project by you, as defined in the Apache-2.0 license, shall
be dual licensed as above, without any additional terms or conditions.
