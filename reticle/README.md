# reticle

Hardware attestation SDK for JavaScript and TypeScript. Cryptographically verifies AMD SEV-SNP, Intel TDX, and NVIDIA GPU attestations from an [attestation server](https://github.com/prem-research/reticle) — runs in Node.js, Bun, Deno and the browser via WASM.

## Install

```bash
npm install @premai/reticle
```

## Quick start

```typescript
import { ClientBuilder } from "@premai/reticle";

const client = await new ClientBuilder("https://attestation.example.com")
  .build();

// End-to-end attestation: discovers modules, generates nonces,
// verifies cryptographic signatures and certificate chains
const result = await client.attest();

console.log("CPU:", result.modules().cpu());   // CpuModule.Sev or CpuModule.Tdx
console.log("GPU:", result.modules().gpu());   // GpuModule.Nvidia or undefined
```

## API

### Mock attestation

Mock CPU and GPU reports are rejected by default. Opt in with
`ClientBuilder.with_mock_attestation()` to check the same manifest/nonce and
CPU/nonce bindings used by the server. Mock reports contain no hardware
evidence and do not undergo Rego policy evaluation.

For local development without policy and measurement services:

```typescript
const client = await new ClientBuilder("http://localhost:8000")
  .with_mock_attestation()
  .unsafe_client()
  .build();
const result = await client.attest();
// result.modules(): CpuModule.Mock and GpuModule.Mock
```

`with_mock_attestation()` and `unsafe_client()` are independent: the former
allows mock reports, while the latter skips loading policies and reference
measurements without enabling mocks.

The result works with `AttestedHttp` as usual. For `cvmcli`, use
`--mock-attestation` to accept mocks and optionally `--skip-policy` to skip
loading policies and reference measurements.

### `ClientBuilder`

Creates and configures a `Client` instance. `build()` is async.

```typescript
const client = await new ClientBuilder(url)
  .with_authorization("Bearer <token>")  // optional: set Authorization header
  .with_kds(new Kds(kdsUrl))             // optional: custom AMD KDS cache
  .with_pcs(new Pcs(pcsUrl))             // optional: custom Intel PCS cache
  .with_policies_url(policiesUrl)        // optional: custom OPA policies index URL
  .build();
```

### `Client`

#### High-level (recommended)

These methods handle nonce generation, request, and full cryptographic verification in a single call:

| Method | Returns | Description |
|---|---|---|
| `client.attest()` | `Promise<AttestResult>` | Full attestation of all available modules (CPU + GPU) |
| `client.attest_sev()` | `Promise<void>` | AMD SEV-SNP attestation only |
| `client.attest_tdx()` | `Promise<void>` | Intel TDX attestation only |
| `client.attest_nvidia()` | `Promise<ResponseHeaders>` | NVIDIA GPU attestation only |

To pass custom query parameters, call `set_query` before attesting:

```typescript
const query = new QueryParams()
  .with("model", "my-model")
  .with("version", "1.0");

client.set_query(query);
await client.attest();
```

#### Low-level

These methods fetch and parse attestation evidence (**discouraged**) — useful when you need to inspect raw data or implement custom validation:

| Method | Returns | Description |
|---|---|---|
| `client.request_modules()` | `Promise<Modules>` | List available attestation modules on the server |
| `client.request_sev(nonce: SevNonce)` | `Promise<ParsedAttestation>` | Fetch raw SEV-SNP attestation report |
| `client.request_tdx(nonce: TdxNonce)` | `Promise<TdxQuote>` | Fetch raw TDX quote |
| `client.request_nvidia(nonce: NvidiaNonce)` | `Promise<NvidiaAttestResult>` | Fetch raw NVIDIA EAT attestation result |

### `AttestResult`

Returned by `client.attest()`.

| Method | Returns | Description |
|---|---|---|
| `result.modules()` | `Modules` | CPU and GPU module info |
| `result.headers()` | `AttestHeaders` | HTTP response headers from attestation requests |

`Modules` exposes:
- `.cpu()` → `CpuModule` (`CpuModule.Sev` or `CpuModule.Tdx`)
- `.gpu()` → `GpuModule | undefined` (`GpuModule.Nvidia` or `undefined`)
- `.has_gpu()` → `boolean`

`AttestHeaders` exposes:
- `.cpu()` → `ResponseHeaders | undefined`
- `.gpu()` → `ResponseHeaders | undefined`

### `AttestedHttp`

Use `new_with_gateway_headers` to set headers on every outer POST to the OHTTP gateway. The gateway can read these headers. Headers passed to the Fetch call are encrypted with the inner request.

```typescript
import { AttestedHttp } from "@premai/reticle";

const tunnel = AttestedHttp.new_with_gateway_headers(
  result,
  new Headers({ Authorization: `Bearer ${gatewayToken}` }),
);
const response = await tunnel.fetch_client()(new Request(backendUrl), {
  headers: { Authorization: `Bearer ${backendToken}` },
});
```

The client sets the outer `Content-Type` and `Accept` to the OHTTP media types. For cross-origin browser requests, the gateway's CORS policy must allow the supplied header names.

An outer gateway HTTP 400 response causes `make_request()` and the function returned by `fetch_client()` to reject with `error.kind === OhttpKeyError.InvalidKey`. Import `OhttpKeyError` from the package to check this value. This classification uses the outer status code alone. Decrypted backend responses retain their own HTTP status.

### `QueryParams`

Pass custom query parameters to the attestation server. The `nonce` key is reserved and will throw if used.

```typescript
const query = new QueryParams()
  .with("model", "my-model")
  .with("version", "1.0");

client.set_query(query);
```

### Low-level sub-module usage

Lower-level types are available as top-level named exports:

```typescript
import {
  fetch_keychain,
  EATToken,
  Kds,
  NvidiaNonce,
  SevNonce,
} from "@premai/reticle";

// NVIDIA: manual token parsing and verification
const keychain = await fetch_keychain();
const nonce = NvidiaNonce.generate();
const token = EATToken.parse(rawJwt);
const claims = token.verify(keychain, nonce);

// AMD SEV-SNP: manual certificate chain verification
const kds = new Kds("https://kds.example.com");
const sevNonce = SevNonce.generate();
const chain = await kds.fetch_certificates(attestation);
attestation.verify(chain, sevNonce);
```

## Memory management

WASM objects are not garbage-collected automatically. Call `.free()` when done, or use `using` (TypeScript 5.2+) for automatic disposal:

```typescript
using client = await new ClientBuilder(url).build();
using result = await client.attest();
// automatically freed at end of scope
```

## Examples

- **[Bun](../examples/bun)** — minimal CLI attestation
- **[Vite](../examples/vite)** — browser UI with attestation status

## License

See [LICENSE](../LICENSE).
