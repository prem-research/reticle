# Attestation Server

Axum service providing CPU/GPU attestation and a streaming OHTTP reverse proxy for confidential workloads.

## Operation

At startup, the server detects SEV-SNP (`/dev/sev-guest`), TDX (`/dev/tdx-guest`), or Azure Confidential VM (IMDS), in that order. NVIDIA support is enabled when `/dev/nvidiactl` exists; initialization remotely attests the GPUs, verifies the returned evidence, and enables confidential-compute operation. A supported CPU platform is mandatory.

Each process generates an ephemeral OHTTP key (X-Wing KEM; HKDF-SHA256 with AES-128-GCM or ChaCha20-Poly1305). Its public configuration is included in the pod manifest alongside the workload ID and PodVM image version. Attestation binds the manifest to the client nonce; optional NVIDIA evidence binds the CPU report to the same nonce. Binding uses SHA-512 over `nonce || postcard(data)`, truncated to the platform's input size.

Clients must verify the evidence, bindings, and manifest policy before trusting the OHTTP key. Restarting the server rotates the key and requires fresh attestation. The gateway decrypts chunked OHTTP/BHTTP requests, forwards them to configured backends, and streams encrypted BHTTP responses.

## Endpoints

| Method | Path | Contract |
| --- | --- | --- |
| GET | `/attestation/modules` | Detected modules, e.g. `{"cpu":"Tdx","gpu":null}`. CPU: `Sev`, `Tdx`, or `Azure`; GPU: `Nvidia` or `null`. Debug mock mode returns `{"cpu":"Mock","gpu":"Mock"}`. |
| GET | `/attestation/attest?nonce=<nonce>` | Returns a JSON `CvmReport` containing `manifest`, `cpu`, and `gpu`. Nonce must decode to exactly 64 bytes; accepts hex or unpadded base64url, trying hex first. |
| GET | `/gateway/key_config` | Returns `{"key_config":"<base64>"}` **without attestation** when `debug.raw_key_endpoint` is enabled. Otherwise returns HTTP 403. |
| POST | `/gateway/` | Chunked OHTTP-encapsulated BHTTP request; returns `message/ohttp-chunked-res`. Request reader is capped at 20 MiB. Backend status and headers are carried inside the encrypted response. |

`CvmReport.cpu` is externally tagged as `Sev`, `Tdx` (base64 quote), or `Azr`; `gpu` is `"Absent"` or `{"Nvidia":"<detached EAT>"}`. The manifest contains `podvm_version`, `workload_id`, and `ohttp_key_config: {"key_config":"<base64>"}`. See [`attestation-protocol`](../attestation-protocol/src/report.rs) for evidence schemas.

In debug mock mode, both `cpu` and `gpu` are `{"Mock":"<base64 bound nonce>"}`. These are unsigned test data, not verifiable hardware evidence.

Handler errors return `{"failed":true,"error":"..."}` with HTTP 500 by default. Invalid or missing nonce query parameters return HTTP 400. Unknown routes return HTTP 404 with `route not found`. No application-level authentication is implemented.

Browser CORS is handled by Axum middleware and allows any origin (`*`), GET/POST, and `Content-Type`/`Authorization` headers. Valid unrouted CORS OPTIONS preflights return an empty HTTP 204; disallowed methods or headers return HTTP 403. Cookie credentials are not supported. This applies only to this server; collateral and policy services need their own CORS configuration.

## Configuration

The server loads `./config.toml` relative to its working directory, then applies `RETICLE_` environment overrides. The file is required even when environment variables supply configuration values. `RETICLE_CONFIG` does not select a different path.

A minimal configuration with one forwarding route:

```toml
address = "127.0.0.1"
port = 8000

[[gateway.routes]]
path = "/api"
forward_to = "http://127.0.0.1:8080"
```

`address` (an IPv4 or IPv6 address), `port` (an unsigned 16-bit integer), and `gateway.routes` are required in the merged configuration. There are no built-in defaults for the address or port; the values above are examples. Keep `address` and `port` before any TOML table declarations. Missing required fields or invalid types prevent startup. `gateway.headers` and its individual allowlists are optional and default to empty.

Routes match decrypted request paths on segment boundaries. The matched prefix is replaced with the backend URL's path, preserving the request query: `/api/v1?q=x` becomes `http://127.0.0.1:8080/v1?q=x`. The configured backend determines the host, not the encapsulated authority. Redirects are not followed; hop-by-hop headers are stripped and request and response trailers are forwarded inside the encrypted BHTTP message. Request trailer names must be declared in the `Trailer` header before streaming begins (required by the HTTP/1 backend transport); undeclared or forbidden fields fail the request. Trailer fields are limited to 64 KiB in total name/value bytes. The Reticle client does not yet expose trailers. Use `[gateway]` with `routes = []` if no forwarding routes are needed.

### Debug mock attestation

To exercise the server without CPU/GPU attestation hardware, add:

```toml
[debug]
mock_attestation = true
```

This option defaults to `false`. When enabled, it skips hardware detection and initializes **both** mock providers instead of real CPU/GPU providers, even on a TEE host. There is no mixed mock/hardware mode or automatic fallback. The real nonce/manifest binding flow is preserved: mock CPU evidence echoes its 64-byte bound nonce, and mock GPU evidence echoes its 32-byte bound nonce.

Mock mode logs a warning and provides **no attestation security**; the Reticle client requires `ClientBuilder.with_mock_attestation()` to accept mock reports and checks their nonce bindings without hardware or policy verification. Use it only for development/testing. PodVM metadata files, normal server/gateway configuration, and existing build/runtime library dependencies are still required.

#### Test coverage

Run `cargo test -p attestation-protocol -p attestation-server`.

The mock-specific tests cover:

- **Protocol:** explicit mock tags and base64 nonce round-trips for both CPU and GPU; existing GPU JSON and a representative CPU Postcard encoding stay unchanged. CPU Postcard bytes participate in GPU nonce binding.
- **Configuration:** mocks require explicit opt-in, and `RETICLE_DEBUG__MOCK_ATTESTATION` overrides TOML in either direction.
- **HTTP handlers:** discovery advertises both mocks; two requests against the same manifest preserve both nonce bindings and the OHTTP key; invalid nonces remain rejected.

HTTP tests inject synthetic metadata and real ephemeral OHTTP keys, without reading PodVM files or accessing attestation hardware. They do not test hardware evidence or verifier acceptance.

### Raw OHTTP key endpoint

`debug.raw_key_endpoint` defaults to `false`. To allow clients to fetch the public OHTTP key configuration directly from `GET /gateway/key_config` without attestation, set:

```toml
[debug]
raw_key_endpoint = true
```

Add the setting to the existing `[debug]` table if you already have one. It works independently of `mock_attestation`. When disabled, the endpoint returns HTTP 403; clients can still obtain the public key configuration from the manifest returned by `/attestation/attest`.

### Environment overrides

Environment values take precedence over matching TOML values without modifying the file. The loader removes the `RETICLE_` prefix, lowercases the key, and treats double underscores (`__`) as nested field separators. Single underscores remain part of a field name; for example, `RETICLE_GATEWAY__HEADERS__RESPONSE_TRAILERS` maps to `gateway.headers.response_trailers`.

Values are parsed as booleans, integers, or floating-point numbers when possible, and otherwise remain strings. JSON/TOML arrays and comma-separated lists are not parsed from environment values, so configure route arrays and header allowlists in `config.toml`; setting the example nested variable to a list string would fail deserialization. Empty environment values are not ignored.

| Variable | Purpose |
| --- | --- |
| `RETICLE_ADDRESS` | Overrides the top-level `address`, e.g. `0.0.0.0`. |
| `RETICLE_PORT` | Overrides the top-level `port`, e.g. `9000`. |
| `RETICLE_DEBUG__MOCK_ATTESTATION` | Set to `true` to replace both CPU and GPU attestation with debug mocks; defaults to `false`. |
| `RETICLE_DEBUG__RAW_KEY_ENDPOINT` | Set to `true` to allow direct OHTTP public key fetching without attestation; defaults to `false`. |
| `RUST_LOG` | Application log filter; default: `info`. Handled separately from `config.toml`. |

`ROCKET_ADDRESS` and `ROCKET_PORT` are no longer used, including the legacy values still set by the Dockerfile. Set the bind address and port in `config.toml` or through the corresponding `RETICLE_` variables.

### Forwarding fields across the encryption boundary

Optional global allowlists copy selected fields without removing them from the encrypted message:

```toml
[gateway.headers]
request = ["x-request-id"]
response = ["x-request-id"]
response_trailers = ["x-token-usage"]
```

`request` copies outer HTTP request headers into the backend request. If a selected name occurs in both outer and encrypted request headers, the gateway returns HTTP 400 before contacting the backend, even when values match. `response` copies backend headers into the outer response. `response_trailers` copies backend trailers into outer HTTP trailers after the encrypted stream finishes successfully. For example, a CVM LLM router can report `x-token-usage` at the end of its stream for an external billing consumer. These selected response fields are visible outside encryption.

Lists default to empty, names are case-insensitive, absent fields are ignored, and repeated header values are preserved. Repeated outer trailer values are comma-combined for HTTP/1 compatibility. Invalid names, transport-controlled fields, and envelope fields such as `content-type`, `content-encoding`, `content-range`, and `trailer` are rejected at startup; trailer rules also enforce the existing forbidden-field restrictions. Fields named by `Connection` are excluded. Rules apply to every gateway route and do not rename fields.

Use a client that exposes HTTP body trailer frames, advertise `TE: trailers` for HTTP/1.1, and consume the complete response body before reading trailers. The gateway supplies the outer `Trailer` declaration and does not buffer the complete response or promote trailers into initial headers. In Rust, convert a `reqwest::Response` into `http::Response<reqwest::Body>` and use `http_body_util::BodyExt::frame()` to inspect data and trailer frames. Convenience methods such as `bytes()` discard trailers. Browser Fetch and the Reticle client do not expose these trailers; CORS behavior is unchanged.

Required PodVM metadata files (fixed paths):

- `/run/podvm/os-release`: `KEY=VALUE` lines including `IMAGE_VERSION`.
- `/run/podvm/initdata.toml`: string fields `algorithm`, `version`, and a `[data]` string map containing `id` (workload ID).

Expose the selected platform's devices with appropriate permissions. TDX additionally requires a working configfs TSM quote provider under `/sys/kernel/config`; the container entrypoint mounts configfs when `/dev/tdx-guest` exists, requiring mount privileges if not already mounted. Azure requires IMDS access and `/dev/tpmrm0` or `/dev/tpm0`. NVIDIA requires its devices, NVML/NVAT runtime libraries, and network access to remote attestation/key services. Missing metadata or platform initialization failures prevent startup. SIGINT and SIGTERM stop accepting connections and drain active requests before shutting down the NVIDIA SDK.

## Run

Save the configuration above as `attestation-server/config.toml`. From the repository root, with platform dependencies and metadata available:

```sh
cargo build --release -p attestation-server
cd attestation-server
RETICLE_ADDRESS=0.0.0.0 RETICLE_PORT=8000 ../target/release/attestation-server
```

The Dockerfile packages the prebuilt `target/release/attestation-server` and `${SYSROOT}/lib` from the repository-root build context. Its working directory is `/app`, so mount the configuration at `/app/config.toml` (for example, `--mount type=bind,src=/absolute/path/config.toml,dst=/app/config.toml,readonly`). The image does not include `config.toml`. Mount the PodVM metadata and pass the required devices/libraries. Set `address = "0.0.0.0"` in the file or pass `-e RETICLE_ADDRESS=0.0.0.0` to listen on all IPv4 interfaces; configure `port = 8000` or pass `-e RETICLE_PORT=8000` to match the image's exposed port.
