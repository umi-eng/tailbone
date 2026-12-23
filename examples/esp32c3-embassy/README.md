# ESP32-C3 (`embassy-rs` + `smoltcp`) Tailscale Example

Runs a Tailscale node on an ESP32-C3 using `tailbone-smoltcp::TailboneNode`.
`esp-hal`, `esp-radio`, `esp-rtos`, and `embassy-net` provide the outer Wi-Fi
UDP/TCP sockets; `smoltcp` + `wg-smoltcp` provide the inner Tailscale stack.
The control connection uses TLS via `embedded-tls`.

The example exposes:

- ICMP echo reply (`ping <tailscale-ip>`)
- HTTP server on TCP `:80` (`curl http://<tailscale-ip>/`)
- UDP echo server on `:7777` (`nc -u <tailscale-ip> 7777`)

## macOS Prerequisites

```sh
rustup target add riscv32imc-unknown-none-elf
cargo install espflash
```

Connect the ESP32-C3 over USB Serial/JTAG or USB-UART and verify
`espflash board-info --port <port>` sees it. If `espflash` cannot auto-detect
the port, set `ESPFLASH_PORT=/dev/cu.usbmodem...` or pass `--port`.

## 1. Create a Tailscale Auth Key

In the Tailscale admin console, go to **Settings → Keys** and create an auth
key. A reusable key is convenient while iterating; a one-off key is fine for a
single flash. Copy the key (`tskey-auth-...`).

## 2. Flash and Run the ESP32-C3

```sh
cd examples/esp32c3-embassy
WIFI_SSID="your-ssid" \
WIFI_PASSWORD="your-password" \
CONTROL_URL="https://controlplane.tailscale.com" \
PREAUTH_KEY="tskey-auth-..." \
HOSTNAME="esp32c3" \
cargo run --release
```

Note the `Connected as esp32c3: ip=Some(100.x.y.z), ...` line printed in the
serial logs. That is the ESP32-C3's Tailscale IP.

Each boot generates fresh machine/node/disco keys, so every boot registers a
new node on Tailscale; delete stale nodes from the admin console (or persist
the keys in flash for a production device).

## 3. Interact With the ESP32-C3 Over Tailscale

From another device on the same tailnet (for example your Mac with Tailscale
installed):

```sh
ping -c 3 <esp_tailscale_ip>
curl http://<esp_tailscale_ip>/
echo "hello esp32" | nc -u -w 2 <esp_tailscale_ip> 7777
```

You can also use the `std-smoltcp` example on your Mac as a peer. It supports
TLS, so it can connect to Tailscale's control plane directly:

```sh
# In another shell, from the repo root (reuse PREAUTH_KEY from step 2):
cargo run -p std-smoltcp -- https://controlplane.tailscale.com "$PREAUTH_KEY" laptop 7778 <esp_tailscale_ip>:7777
```

The ESP32-C3 echoes each UDP ping, and the Mac logs:

```text
RX from <esp_tailscale_ip>:7777: "ping from tailbone"
```

## Notes

- The outer UDP socket is bound to `:41641` (Tailscale's default port) and the
  ESP32-C3 advertises its Wi-Fi IP as a direct endpoint. Peers on the same LAN
  can reach it directly. DERP relay is disabled in this example because the
  embedded TLS verifier does not handle the DERP server's extra self-signed
  certificate.
- The example embeds ISRG Root X1 (`src/isrg-root-x1.der`) and the Tailscale
  control plane public key (`TAILSCALE_CONTROL_KEY`). Update them if Tailscale
  or Let's Encrypt rotates them.
- `TLS_READ_BUF_SIZE` (8 KiB) must be large enough for the largest TLS record
  from the control server. Increase it if you have many peers.
- `Clock::tai64n()` derives TAI64N timestamps from uptime plus a fixed base.
  WireGuard peers reject non-increasing timestamps, so after a reboot the
  handshake may be rejected until uptime passes the previous boot's uptime.
  Persist a boot counter or use an RTC for production.
- `MAP_BUF_SIZE` (32 KiB) must be large enough for the netmap JSON returned by
  your control server. Increase it if you have many peers.
- The example uses `MAX_PEERS = 8`, `MAX_IPS = 4`, `MAX_EPS = 4`,
  `MAX_REGIONS = 4`, and `REPLAY_WORDS = 4` to keep RAM usage low.
