# p115-rs

Clean-room, high-performance, dual-licensed (`MIT OR Apache-2.0`) Rust SDK for the 115 Cloud protocol.

- **Pure Rust & `rustls`**: Zero OpenSSL system dependency, zero `unsafe` code (`#![forbid(unsafe_code)]`).
- **Business-agnostic**: Strictly decoupled from media servers, databases, or web frameworks.
- **Anti-risk-control transport pipeline**: Singleflight deduplication, 24h circuit breaker (`Closed` / `Open` / `HalfOpen`), read/write adaptive token buckets, and multi-endpoint health rotation.

## Workspace Crates

| Crate | Responsibility |
| :--- | :--- |
| `p115-core` | Errors (`P115Error`), 18-client `ClientApp` (`ssoent`) mapping, `GuardPolicy`, `GuardState`, and `GuardObserver` |
| `p115-cipher` | Clean-room RSA/P-224 ECDH + AES-128-CBC transport crypto, upload hash helpers, and Base-36 `pickcode <-> file_id` codecs |
| `p115-client` | Async `P115Client` & `P115OpenClient` over `reqwest` (`rustls`), QR login, directory/file ops, share, offline, and life events |
| `p115-fs` | Async paginated directory streams, `life_list` / `life_behavior` cursor streams, 0-byte share traversal, and OSS uploads |
| `p115-302` | Lightweight UA-keyed 302 direct-link resolver primitives |

## Project-Isolated Development Setup

Requires `mise` and `rustup` (`--default-toolchain none`) on the host:

```bash
mise trust && mise install
cargo check --workspace
```

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option. All cryptographic and `pickcode` implementations are clean-room Rust implementations with zero GPL dependencies.
