# Attestation Server

Axum service providing CPU/GPU attestation and a streaming OHTTP reverse proxy for confidential workloads.

## Operation

At startup, the server detects SEV-SNP (`/dev/sev-guest`), TDX (`/dev/tdx-guest`), or Azure Confidential VM (IMDS), in that order. NVIDIA support is enabled when `/dev/nvidiactl` exists; initialization remotely attests the GPUs, verifies the returned evidence, and enables confidential-compute operation. A supported CPU platform is mandatory.

Each process generates an ephemeral OHTTP key (X-Wing KEM; HKDF-SHA256 with AES-128-GCM or ChaCha20-Poly1305). Its public configuration is included in the pod manifest alongside the workload ID and PodVM image version. Attestation binds the manifest to the client nonce; optional NVIDIA evidence binds the CPU report to the same nonce. Binding uses SHA-512 over `nonce || postcard(data)`, truncated to the platform's input size.

Clients must verify the evidence, bindings, and manifest policy before trusting the OHTTP key. Restarting the server rotates the key and requires fresh attestation. The gateway decrypts chunked OHTTP/BHTTP requests, forwards them to configured backends, and streams encrypted BHTTP responses.

## Endpoints

| Method | Path | Contract |
| --- | --- | --- |
| GET | `/attestation/modules` | Detected modules, e.g. `{"cpu":"Tdx","gpu":null}`. CPU: `Sev`, `Tdx`, or `Azure`; GPU: `Nvidia` or `null`. |
| GET | `/attestation/attest?nonce=<nonce>` | Returns a JSON `CvmReport` containing `manifest`, `cpu`, and `gpu`. Nonce must decode to exactly 64 bytes; accepts hex or unpadded base64url, trying hex first. |
| GET | `/gateway/key_config` | JSON `{"key_config":"<base64>"}` containing the encoded public OHTTP key configuration, **without attestation**. |
| POST | `/gateway/` | Chunked OHTTP-encapsulated BHTTP request; returns `message/ohttp-chunked-res`. Request reader is capped at 20 MiB. Backend status and headers are carried inside the encrypted response. |

`CvmReport.cpu` is externally tagged as `Sev`, `Tdx` (base64 quote), or `Azr`; `gpu` is `"Absent"` or `{"Nvidia":"<detached EAT>"}`. The manifest contains `podvm_version`, `workload_id`, and `ohttp_key_config: {"key_config":"<base64>"}`. See [`attestation-protocol`](../attestation-protocol/src/report.rs) for evidence schemas.

Handler errors return HTTP 500 with `{"failed":true,"error":"..."}`; invalid or missing nonce query parameters return HTTP 422. Unknown routes return HTTP 404 with `route not found`. No application-level authentication is implemented.

Browser CORS is handled by Axum middleware and allows any origin (`*`), GET/POST, and `Content-Type`/`Authorization` headers. Valid unrouted CORS OPTIONS preflights return an empty HTTP 204; disallowed methods or headers return HTTP 403. Cookie credentials are not supported. This applies only to this server; collateral and policy services need their own CORS configuration.

## Configuration

`RETICLE_CONFIG` selects the required TOML file; default: `./config.toml`, relative to the working directory.

```toml
[[gateway.routes]]
path = "/api"
forward_to = "http://127.0.0.1:8080"
```

Routes match decrypted request paths on segment boundaries. The matched prefix is replaced with the backend URL's path, preserving the request query: `/api/v1?q=x` becomes `http://127.0.0.1:8080/v1?q=x`. The configured backend determines the host, not the encapsulated authority. Redirects are not followed; hop-by-hop headers are stripped and request and response trailers are forwarded inside the encrypted BHTTP message. Request trailer names must be declared in the `Trailer` header before streaming begins (required by the HTTP/1 backend transport); undeclared or forbidden fields fail the request. Trailer fields are limited to 64 KiB in total name/value bytes. The Reticle client does not yet expose trailers. Use `[gateway]` with `routes = []` if no forwarding routes are needed.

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

| Variable | Purpose |
| --- | --- |
| `RETICLE_CONFIG` | Gateway configuration path. |
| `RETICLE_ADDRESS` | Bind address; default: `127.0.0.1`. Falls back to `ROCKET_ADDRESS`, which the container sets to `0.0.0.0`. |
| `RETICLE_PORT` | Listening port; default: `8000`. Falls back to `ROCKET_PORT`, which the container sets to `8000`. |
| `RUST_LOG` | Application log filter; default: `info`. |

Required PodVM metadata files (fixed paths):

- `/run/podvm/os-release`: `KEY=VALUE` lines including `IMAGE_VERSION`.
- `/run/podvm/initdata.toml`: string fields `algorithm`, `version`, and a `[data]` string map containing `id` (workload ID).

Expose the selected platform's devices with appropriate permissions. TDX additionally requires a working configfs TSM quote provider under `/sys/kernel/config`; the container entrypoint mounts configfs when `/dev/tdx-guest` exists, requiring mount privileges if not already mounted. Azure requires IMDS access and `/dev/tpmrm0` or `/dev/tpm0`. NVIDIA requires its devices, NVML/NVAT runtime libraries, and network access to remote attestation/key services. Missing metadata or platform initialization failures prevent startup. SIGINT and SIGTERM stop accepting connections and drain active requests before shutting down the NVIDIA SDK.

## Run

From the repository root, with platform dependencies and metadata available:

```sh
cargo build --release -p attestation-server
RETICLE_CONFIG=attestation-server/config.toml \
  RETICLE_ADDRESS=0.0.0.0 ./target/release/attestation-server
```

The Dockerfile packages the prebuilt `target/release/attestation-server` and `${SYSROOT}/lib` from the repository-root build context. Mount the configuration and PodVM metadata, pass the required devices/libraries, and set `RETICLE_CONFIG` to the mounted file; the image does not include `config.toml`.
