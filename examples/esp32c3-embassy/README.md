# ESP32-C3 (`embassy-rs` + `smoltcp`) Tailscale Example

Runs a Tailscale node on an ESP32-C3 using `tailbone-smoltcp::TailboneNode`.
`esp-hal`, `esp-radio`, `esp-rtos`, and `embassy-net` provide the outer Wi-Fi
UDP/TCP sockets; `smoltcp` + `wg-smoltcp` provide the inner Tailscale stack.
The control connection uses TLS via `embedded-tls`.

The example exposes:

- ICMP echo reply (`ping <tailscale-ip>`)
- HTTP server on TCP `:80` (`curl http://<tailscale-ip>/`)
- UDP echo server on `:7777` (`nc -u <tailscale-ip> 7777`)

## Prerequisites

```sh
rustup target add riscv32imc-unknown-none-elf
cargo install espflash
```

Connect the ESP32-C3 over USB Serial/JTAG or USB-UART and verify
`espflash board-info --port <port>` sees it. If `espflash` cannot auto-detect
the port, set `ESPFLASH_PORT=/dev/cu.usbmodem...` or pass `--port`.

## Run

```sh
cd examples/esp32c3-embassy
WIFI_SSID="your-ssid" \
WIFI_PASSWORD="your-password" \
HOSTNAME="esp32c3" \
cargo run --release
```

`CONTROL_URL` defaults to `https://controlplane.tailscale.com`.

To test the DERP relay path, build with `FORCE_DERP=1`. This disables direct
UDP paths so all peer traffic is relayed through the node's home DERP region:

```sh
cd examples/esp32c3-embassy
WIFI_SSID="your-ssid" \
WIFI_PASSWORD="your-password" \
HOSTNAME="esp32c3" \
FORCE_DERP=1 \
cargo run --release
```

On boot the firmware prints a login URL to the serial console:

```text
Open this URL in a browser to log in: https://login.tailscale.com/a/...
```

Open it in a browser on another device and approve the node. The firmware polls
the control server and continues once authorized. No auth key is embedded in
the firmware.

Note the `Connected as esp32c3: ip=Some(100.x.y.z), ...` line in the serial
logs. That is the ESP32-C3's Tailscale IP.

Each boot generates fresh machine/node/disco keys, so every boot registers a
new node on Tailscale; delete stale nodes from the admin console (or persist
the keys in flash for a production device).

`WIFI_PASSWORD` is still read at build time via `option_env!` and is therefore
compiled into the firmware image; provision it from NVS/secure storage for
production devices.

## Interact

From another device on the same tailnet:

```sh
ping -c 3 <esp_tailscale_ip>
curl http://<esp_tailscale_ip>/
echo "hello esp32" | nc -u -w 2 <esp_tailscale_ip> 7777
```

You can also use the `std-smoltcp` example on your Mac as a peer:

```sh
# From the repo root (reuse PREAUTH_KEY from above):
cargo run -p std-smoltcp -- https://controlplane.tailscale.com "$PREAUTH_KEY" laptop 7778 <esp_tailscale_ip>:7777
```

The ESP32-C3 echoes each UDP ping, and the Mac logs:

```text
RX from <esp_tailscale_ip>:7777: "ping from tailbone"
```

## Notes

- Keys and nonces come from the ESP32-C3 true random number generator: the
  example enables the SAR ADC entropy source (`TrngSource`) and wraps the
  resulting `Trng`, so output is true random independent of radio state.
- The outer UDP socket is bound to `:41641` and the ESP32-C3 advertises its
  Wi-Fi IP as a direct endpoint. DERP is disabled by default; set `FORCE_DERP=1`
  to relay all peer traffic through DERP instead. The embedded TLS verifier
  tolerates the DERP server's trailing self-signed key certificate.
- The example embeds ISRG Root X1 (`src/isrg-root-x1.der`) and the Tailscale
  control plane public key (`TAILSCALE_CONTROL_KEY`). Update them if Tailscale
  or Let's Encrypt rotates them.
- `TLS_READ_BUF_SIZE` (5 KiB) must fit the largest TLS record from the control
  and DERP servers; the observed maximum is 4,466 bytes (the DERP certificate
  chain). The servers ignore RFC 6066 `max_fragment_length`, so the example logs
  each new record-size maximum (`TLS record: type=... content_len=...`) to help
  right-size this buffer. Increase it if you have many peers.
- The heap is tight (128 KiB total). The DERP TLS handshake runs before the
  `TailboneNode` is boxed so the node allocation is not live alongside the
  handshake futures, and Wi-Fi dynamic RX buffers are capped at 4. RSA
  verification of the Let's Encrypt chain (ISRG Root X1 is RSA-4096) needs
  ~12 KiB of transient heap, so keep these budgets in mind when adding
  features.
- `Clock::tai64n()` derives TAI64N timestamps from uptime plus a fixed base.
  WireGuard peers reject non-increasing timestamps, so after a reboot the
  handshake may be rejected until uptime passes the previous boot's uptime.
  Persist a boot counter or use an RTC for production.
- `MAX_PEERS = 8`, `MAX_IPS = 4`, `MAX_EPS = 4`, `MAX_REGIONS = 4`, and
  `REPLAY_WORDS = 4` keep RAM usage low.
