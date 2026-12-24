# tailbone-json

A tiny, allocation-free JSON reader and writer used by `tailbone-proto` and
`tailbone-client` to encode and decode Tailscale/Headscale control protocol
messages.

This is **not** a general-purpose `no_std` JSON parser. It is intentionally
minimal and only covers what Tailbone needs for streaming deserialization of
control plane responses:

- A slice-based pull reader (`JsonReader`) that walks an already-buffered
  document field by field, skipping unknown values without allocating.
- A slice-based push writer (`JsonWriter`) that serializes into a caller-owned
  buffer.
- A small `JsonError` type shared with the incremental `MapResponse` parser in
  `tailbone-proto`.

It does not aim for full RFC 8259 compliance, arbitrary-precision numbers,
serde compatibility, or a convenient general-purpose API. If you need a
general JSON library, use one. This crate exists so Tailbone can parse and
emit the handful of control protocol payloads it cares about on constrained
targets without pulling in a larger dependency.
