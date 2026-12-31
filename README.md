<img src="/.github/assets/reticle.png" width="400px" align="right"></img>

### reticle



Hardware attestation stack for confidential computing environments.

Verifies the integrity of CPUs (AMD SEV-SNP, Intel TDX) and GPUs (NVIDIA) through cryptographic attestation.

Includes an attestation server serving REST APIs and a portable SDK with support for Node.js, Bun, Deno, and browser runtimes.

## Architecture

```
┌─────────────────────────────────────────────────────┐
│                  attestation-server                 │  REST API
│              runtime module detection               │
└──────┬──────────────┬──────────────┬────────────────┘
       │              │              │
┌──────▼─────┐ ┌──────▼─────┐ ┌──────▼─────────┐  ┌───────────┐
│ snp-attest │ │ tdx-attest │ │ nvidia-attest  │  │ libattest │ (Core primitives)
│  AMD SNP   │ │ Intel TDX  │ │  GPU (EAT/JWT) │  └───────────┘
└──────┬─────┘ └──────┬─────┘ └──────┬─────────┘
       │              │              │
       └──────────────┼──────────────┘
                      |
                      │
                ┌─────▼─────┐
                │  reticle  │  Unified WASM SDK
                └───────────┘

```

| Crate | Description |
|---|---|
| **[libattest](./libattest)** | Core library: nonce generation, pluggable `VerificationRule` trait, module detection |
| **[snp-attest](./snp-attest)** | AMD SEV-SNP attestation — report generation & verification via X.509 cert chains |
| **[tdx-attest](./tdx-attest)** | Intel TDX attestation — DCAP quote verification via Intel PCS |
| **[nvidia-attest](./nvidia-attest)** | NVIDIA GPU attestation — EAT/JWT token parsing & signature verification |
| **[reticle](./reticle)** | Unified WASM SDK aggregating all modules, published to npm |
| **[attestation-server](./attestation-server)** | REST server with runtime hardware detection |

## Prerequisites

- Rust toolchain (stable)
- CMake and a C++ compiler (for NVIDIA attestation SDK)
- `libssl-dev`, `pkg-config`
- `wasm-pack` (for WASM builds)
- Optional: `libtss2-dev` (for AMD SEV-SNP with Hyper-V support)

## Architecture support

| Component | AMD64 | ARM64 |
|---|---|---|
| Rust crates and WASM (`libattest`, `snp-attest`, `tdx-attest`, `azure-attest`, `nvidia-attest`, `attestation-protocol`, `reticle`) | ✅ | ✅ |
| `attestation-server` CPU modules | ✅ | ✅ |
| `attestation-server` NVIDIA GPU module | ✅ | ❌ native (✅ cross-compiled for x86_64) |
| `nvat` / `libnvat`, `make nvidia-cpp-sdk`, `make sysroot`, `make attestation-server-image` | ✅ | ❌ native (✅ with x86_64 cross toolchain) |

`nvidia-attest` is pure Rust and builds on both architectures. The NVIDIA C++
SDK (`nvat`/`libnvat`) used by `attestation-server` for GPU attestation is
x86_64-only and cannot be compiled natively on ARM64. On ARM64,
`attestation-server` builds and runs with CPU attestation modules, but NVIDIA
GPU attestation is unavailable. Production builds of `nvat`/`libnvat` and
`attestation-server` with NVIDIA support require an x86_64 target, either on an
x86_64 host, in an emulated AMD64 container, or via the x86_64 cross toolchain
(see [Cross-compiling x86_64](#cross-compiling-x86_64)).

## Build

### NVIDIA C++ SDK

```bash
make nvidia-cpp-sdk
```

This clones, builds, and installs the NVIDIA attestation SDK (`libnvat`) into
the local `./sysroot` directory without `sudo`.

### Rust binaries

```bash
make bins
```

This builds for the host architecture. On ARM64, `attestation-server` is built
without the NVIDIA GPU module.

Optionally build a specific package or feature set:

```bash
make bins PACKAGE=snp-attest FEATURES=hyperv
```

### WASM SDK

```bash
make wasm
```

Produces the `@premai/reticle` npm package in `reticle/pkg/`.

### Docker (attestation-server)

Build the attestation server image locally:

```bash
make attestation-server-image
```

This first builds and caches the required runtime libraries in the gitignored
`./sysroot` directory, then tags the image as `attestation-server:local`. On a
non-x86_64 host with the x86_64 cross toolchain installed, it cross-compiles the
server and builds a `linux/amd64` image. Override the image name as needed:

```bash
make attestation-server-image \
  ATTESTATION_SERVER_IMAGE=attestation-server:dev
```

Remove the cached local sysroot with:

```bash
make clean-sysroot
```

### Cross-compiling x86_64

Cross-compilation is independent of the dev container: any environment with the
x86_64 cross toolchain installed can produce x86_64 artifacts, for example on
an ARM64 host or CI runner. On non-x86_64 hosts, the Makefile automatically uses
the cross toolchain when `x86_64-linux-gnu-gcc`, `x86_64-linux-gnu-g++`, and
`x86_64-linux-gnu-ar` are available: `make sysroot` forwards the Dockerfile
cross build arguments, `make nvidia-cpp-sdk` builds with the x86_64 CMake
toolchain and cross Rust/linker environment, and `make attestation-server-image`
builds the server for `x86_64-unknown-linux-gnu` and packages it as a
`linux/amd64` image.

Install the prerequisites on Debian/Ubuntu ARM64 hosts:

```bash
sudo apt-get install gcc-x86-64-linux-gnu g++-x86-64-linux-gnu
rustup target add x86_64-unknown-linux-gnu
```

The dev container Dockerfile builds its sysroot for the host architecture by
default, but accepts build arguments to cross-compile an x86_64 sysroot:

| Build argument | Value for x86_64 |
|---|---|
| `TARGET_TRIPLE` | `x86_64-linux-` |
| `OPENSSL_TARGET` | `linux-generic64` |
| `RUST_TARGET` | `x86_64-unknown-linux-gnu` |

To use a cross-compiling x86_64 dev container on ARM64, add those arguments to
the build and the cross environment variables to `.devcontainer/devcontainer.json`:

```json
"build": {
    "dockerfile": "Dockerfile",
    "target": "development",
    "args": {
        "TARGET_TRIPLE": "x86_64-linux-",
        "OPENSSL_TARGET": "linux-generic64",
        "RUST_TARGET": "x86_64-unknown-linux-gnu"
    }
},
"containerEnv": {
    "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER": "/usr/bin/x86_64-linux-gnu-gcc",
    "PKG_CONFIG_ALLOW_CROSS": "1",
    "PKG_CONFIG_PATH": "/x86_64-sysroot/lib/pkgconfig:/x86_64-sysroot/share/pkgconfig",
    "PKG_CONFIG_SYSROOT_DIR": "/x86_64-sysroot"
}
```

Outside the dev container, build the sysroot libraries with
`--host=x86_64-linux-gnu` / `--cross-compile-prefix=x86_64-linux-gnu-`, then
set:

```bash
export TARGET_TRIPLE=x86_64-linux-
export RUST_TARGET=x86_64-unknown-linux-gnu
export OPENSSL_TARGET=linux-generic64
export SYSROOT=/x86_64-sysroot
export PKG_CONFIG_ALLOW_CROSS=1
export PKG_CONFIG_PATH="$SYSROOT/lib/pkgconfig:$SYSROOT/share/pkgconfig"
export PKG_CONFIG_SYSROOT_DIR="$SYSROOT"
export LD_LIBRARY_PATH="$SYSROOT/lib"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=/usr/bin/x86_64-linux-gnu-gcc
```

These variables are only needed for cross-compilation; native dev containers
do not require them. Cross-compiled x86_64 binaries may need to be run or tested
on an x86_64 host (or in an emulated AMD64 dev container). Building the
`linux/amd64` server image on ARM64 also requires Docker support for emulated
AMD64 builds (for example QEMU/binfmt on Linux). The CI workflow uses the x86_64
variables on its x86_64 runners. `make check-x86_64` accepts either an x86_64
host or an installed x86_64 cross toolchain, and fails with an explanatory error
otherwise.

## Development

### Dev container

The dev container builds its sysroot natively for the Docker host, with native
support on both AMD64 and ARM64. In Zed, choose **Open in Container** or run
`zed --dev-container .` from the repository root. In VS Code, use
**Dev Containers: Rebuild and Reopen in Container**.

On AMD64, run `make nvidia-cpp-sdk` inside the container before building
packages that use `libnvat` (including `attestation-server` with NVIDIA
support).

On ARM64, native development is supported for the portable Rust crates and
WASM. `nvat`/`libnvat` cannot be compiled natively on ARM64, so in the default
native container `make nvidia-cpp-sdk`, `make sysroot`, and
`make attestation-server-image` fail unless the container is built with the
x86_64 cross build arguments (see
[Cross-compiling x86_64](#cross-compiling-x86_64)). For full-stack runtime work
or production builds, including NVIDIA GPU attestation, use an x86_64 host or an
emulated AMD64 dev container: add `--platform=linux/amd64` to both the build
options and run arguments in `.devcontainer/devcontainer.json`:

```json
"build": {
    "dockerfile": "Dockerfile",
    "target": "development",
    "options": ["--platform=linux/amd64"]
},
"runArgs": ["--platform=linux/amd64"]
```

Alternatively, set `DOCKER_DEFAULT_PLATFORM=linux/amd64` when launching the dev
container. Emulation supports the x86_64-only components but is slower.

### Testing the WASM SDK locally

For WASM editing in a Zed dev container, open `zed: open project settings` and
merge the contents of `profiles` → `Reticle WASM` → `settings` from
[`.zed/wasm-profile.json`](.zed/wasm-profile.json) into the top level of
`.zed/settings.json`. Zed doesn't forward the active user profile to the
container's language server. To switch back to native analysis, remove that
Rust Analyzer override from project settings.

Outside a container, merge the profile into your user settings and select it
with `settings profile selector: toggle`. Both setups target
`wasm32-unknown-unknown` and scope Cargo checks to the `reticle` library. The
checks require Clang on `PATH`, which the dev container provides.

1. Build the WASM package:
   ```bash
   make wasm
   ```
2. Link the local package:
   ```bash
   cd reticle/pkg && npm link
   ```
3. Use it in an [example](./examples):
   ```bash
   cd examples/bun && bun link @premai/reticle
   ```

### Running the attestation server

```bash
cargo run -p attestation-server
```

The server auto-detects available hardware modules (SEV-SNP, TDX, NVIDIA GPU) and exposes matching endpoints under `/attestation/`.

## API

| Endpoint | Description |
|---|---|
| `GET /attestation/modules` | Lists available attestation modules on this host |
| CPU attestation routes | Dynamically registered based on detected CPU TEE (SNP or TDX) |
| GPU attestation routes | Registered when NVIDIA GPU module is available |

## License

See [LICENSE](./LICENSE).
