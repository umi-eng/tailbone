# std-smoltcp example

Runs a Tailscale/Headscale node entirely in userspace: inner stack is
`smoltcp` + `wg-smoltcp`, control/DERP/STUN/disco go over `std` sockets.

Control and DERP go through `StdTlsConnector`, so both plaintext Headscale
(`http://`) and TLS servers (`https://`, e.g. `controlplane.tailscale.com`) work.

## Usage

```sh
cargo run -p std-smoltcp -- <control_url> <preauth_key> <hostname> [echo_port] [ping_ip:port]
```

Without `ping_ip:port` the node echoes every packet it receives on `echo_port`.
With `ping_ip:port` it sends `ping from tailbone` to that peer until it answers,
then keeps running.

Each process generates fresh machine/node/disco keys, so every run shows up as a
new node on the control server.

## Tailscale

Create a reusable auth key in the admin console (Settings → Keys → Auth key), then:

```sh
cargo run -p std-smoltcp -- https://controlplane.tailscale.com "$TSKEY" embedded-device 7777
```

Because keys are not persisted, repeated runs create new nodes; delete stale ones
from the admin console.

## Headscale

A Headscale server with its embedded DERP server (which also provides STUN) is
enough. [`headscale/config.yaml`](headscale/config.yaml) is a ready-to-use one;
node state goes in `headscale/data/`, which is gitignored.

From the repo root:

```sh
HS="$PWD/examples/std-smoltcp/headscale"
mkdir -p "$HS/data"

docker run -d --name headscale \
  -p 127.0.0.1:18080:18080 -p 127.0.0.1:13478:13478/udp \
  -v "$HS/config.yaml:/etc/headscale/config.yaml" \
  -v "$HS/data:/var/lib/headscale" \
  ghcr.io/juanfont/headscale:latest serve

docker exec headscale headscale users create iot
export KEY=$(docker exec headscale headscale preauthkeys create --user 1 --reusable | tail -1)
echo "$KEY"   # hskey-auth-...
```

`KEY` must be set in the shell that runs the example; the key is not stored
anywhere else. To wipe the tailnet and start over:
`docker rm -f headscale && rm -rf "$HS/data"`.

Start an echo node, read its Tailscale IP, then point a second node at it:

```sh
cargo run -p std-smoltcp -- http://127.0.0.1:18080 "$KEY" embedded-device 7777
# in another shell
docker exec headscale headscale nodes list     # find embedded-device's 100.64.x.y
cargo run -p std-smoltcp -- http://127.0.0.1:18080 "$KEY" sensor-b 7778 100.64.0.1:7777
```

Expected output:

```text
Connected as sensor-b: ip=Some(100.64.0.2), derp=Some(999), peers=1
Sent UDP ping to 100.64.0.1:7777
Sent UDP ping to 100.64.0.1:7777
RX from 100.64.0.1:7777: "ping from tailbone"
```

## Notes

- `tailscale ping` is a DISCO probe and answers from the router; a plain
  `ping <tailscale-ip>` is ICMP inside the tunnel and is answered by smoltcp
  (`auto-icmp-echo-reply`).
- Payloads are dropped until the WireGuard handshake finishes, which is why the
  first ping is repeated.
- Traffic starts on DERP and upgrades to direct UDP once DISCO finds a path; both
  are exercised by the `headscale_*` tests in `crates/tailbone-smoltcp`.
- `StdTcpConnector` (plaintext) and `StdTlsConnector` (`tls` feature: rustls +
  webpki roots) are interchangeable `TcpConnector`s. On bare metal, supply your
  own (e.g. `embedded-tls`).
- The advertised capability version defaults to 130 (`ClientConfig`).
