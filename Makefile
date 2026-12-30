.PHONY: check-x86_64 nvidia-cpp-sdk bins wasm clean sysroot attestation-server-image clean-sysroot

CMAKE_JOBS ?= $$(nproc)
DOCKER ?= docker
ATTESTATION_SERVER_IMAGE ?= attestation-server:local

LOCAL_SYSROOT := sysroot
LOCAL_SYSROOT_STAMP := $(LOCAL_SYSROOT)/.complete
SYSROOT ?= $(abspath $(LOCAL_SYSROOT))
NVAT_SDK_DIR ?= $(SYSROOT)/.nvidia-attestation-sdk
RUST_TARGET ?= host-tuple
NVAT_CMAKE_TOOLCHAIN := -DCMAKE_TOOLCHAIN_FILE=$(CURDIR)/toolchain-x86_64-linux-gnu.cmake

CROSS_PREFIX ?= x86_64-linux-gnu-
CROSS_CC ?= $(CROSS_PREFIX)gcc
CROSS_CXX ?= $(CROSS_PREFIX)g++
CROSS_AR ?= $(CROSS_PREFIX)ar
HOST_ARCH := $(shell uname -m)

ifeq ($(HOST_ARCH),x86_64)
CROSS_BUILD := 0
else
CROSS_BUILD := 1
endif

ifeq ($(CROSS_BUILD),1)
SYSROOT_DOCKER_ARGS := \
	--build-arg TARGET_TRIPLE=x86_64-linux- \
	--build-arg OPENSSL_TARGET=linux-generic64 \
	--build-arg RUST_TARGET=x86_64-unknown-linux-gnu
CARGO_TARGET_FLAG := --target x86_64-unknown-linux-gnu
ATTESTATION_SERVER_BINARY := target/x86_64-unknown-linux-gnu/release/attestation-server
DOCKER_PLATFORM_ARGS := --platform linux/amd64
CROSS_ENV := \
	PKG_CONFIG_ALLOW_CROSS=1 \
	CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=$(CROSS_CC) \
	CC_x86_64_unknown_linux_gnu=$(CROSS_CC) \
	CXX_x86_64_unknown_linux_gnu=$(CROSS_CXX) \
	AR_x86_64_unknown_linux_gnu=$(CROSS_AR)
else
SYSROOT_DOCKER_ARGS :=
CARGO_TARGET_FLAG :=
ATTESTATION_SERVER_BINARY := target/release/attestation-server
DOCKER_PLATFORM_ARGS :=
CROSS_ENV :=
endif

check-x86_64:
	@if [ "$(HOST_ARCH)" = x86_64 ]; then \
		exit 0; \
	fi; \
	if command -v "$(CROSS_CC)" >/dev/null 2>&1 && \
	   command -v "$(CROSS_CXX)" >/dev/null 2>&1 && \
	   command -v "$(CROSS_AR)" >/dev/null 2>&1; then \
		exit 0; \
	fi; \
	echo "error: libnvat and attestation-server target x86_64; install the x86_64 cross toolchain (e.g. gcc-x86-64-linux-gnu and g++-x86-64-linux-gnu) or use an x86_64 host / emulated amd64 container for full-stack and production builds" >&2; \
	exit 1

# The SDK lists OpenSSL before static libcurl; retain it for libcurl's references.
nvidia-cpp-sdk: check-x86_64
	mkdir -p "$(SYSROOT)"
	git clone \
		-b main \
		--depth 1 \
		https://github.com/coval3nte/attestation-sdk \
		"$(NVAT_SDK_DIR)" || true \
	&& cd "$(NVAT_SDK_DIR)" \
	&& git fetch --depth 1 origin 6d04df39fdf2e7ad5e7baef6b94f20ab5e9385b0 \
	&& git checkout 6d04df39fdf2e7ad5e7baef6b94f20ab5e9385b0 \
	&& cd nv-attestation-sdk-cpp \
	&& rm -rf build \
	&& export SYSROOT="$(abspath $(SYSROOT))" \
	PKG_CONFIG_SYSROOT_DIR= \
	PKG_CONFIG_PATH="$(SYSROOT)/lib/pkgconfig:$(SYSROOT)/share/pkgconfig" \
	$(CROSS_ENV) \
	&& cmake -S . -B build \
		-DUSE_SYSTEM_DEPS=ON \
		$(NVAT_CMAKE_TOOLCHAIN) \
		-DCMAKE_PREFIX_PATH="$(SYSROOT)" \
		-DCMAKE_INSTALL_PREFIX="$(SYSROOT)" \
		-DCMAKE_INSTALL_LIBDIR=lib \
		-DCMAKE_SHARED_LINKER_FLAGS="-Wl,--no-as-needed" \
		-DCMAKE_FIND_LIBRARY_SUFFIXES=".a" \
		-DCMAKE_FIND_ROOT_PATH_MODE_INCLUDE=$${CMAKE_FIND_ROOT_PATH_MODE_INCLUDE:-} \
	&& cmake --build build -j$(CMAKE_JOBS) \
	&& cmake --install build --strip

PACKAGE ?=
FEATURES ?=

bins:
	# tmp fix
	#([ ! -f /usr/local/include/nvat.h ] && sudo cp $${SYSROOT:-/usr/local}/include/nvat.h /usr/local/include) || true

	cargo build --target $(RUST_TARGET) --release \
		$(if $(PACKAGE),-p $(PACKAGE),) \
		$(if $(FEATURES),--no-default-features --features "$(FEATURES)",)

	# TODO: fix
	#cp $${SYSROOT:-/usr/local}/lib/libnvat.so.1.1.0 $(CURDIR)

wasm:
	wasm-pack build reticle

sysroot: check-x86_64 $(LOCAL_SYSROOT_STAMP)

$(LOCAL_SYSROOT_STAMP): .devcontainer/Dockerfile Makefile
	rm -rf "$(LOCAL_SYSROOT)"
	$(DOCKER) build \
		--file .devcontainer/Dockerfile \
		$(SYSROOT_DOCKER_ARGS) \
		--target sysroot-export \
		--output type=local,dest=$(LOCAL_SYSROOT) \
		.
	find "$(LOCAL_SYSROOT)" -name '*.pc' -exec \
		sed -i 's|/x86_64-sysroot|$${pcfiledir}/../..|g' {} +
	$(MAKE) nvidia-cpp-sdk SYSROOT="$(abspath $(LOCAL_SYSROOT))"
	touch "$@"

attestation-server-image: check-x86_64 $(LOCAL_SYSROOT_STAMP)
	env -u SYSROOT \
		PKG_CONFIG_SYSROOT_DIR= \
		PKG_CONFIG_PATH="$(abspath $(LOCAL_SYSROOT))/lib/pkgconfig:$(abspath $(LOCAL_SYSROOT))/share/pkgconfig" \
		NVAT_INCLUDE_DIR="$(abspath $(LOCAL_SYSROOT))/include" \
		NVAT_LIBRARY="$(abspath $(LOCAL_SYSROOT))/lib" \
		RUSTFLAGS="-L$(abspath $(LOCAL_SYSROOT))/lib -lssl -lcrypto" \
		$(CROSS_ENV) \
		cargo build --release $(CARGO_TARGET_FLAG) -p attestation-server
	$(DOCKER) build \
		--file attestation-server/Dockerfile \
		$(DOCKER_PLATFORM_ARGS) \
		--build-arg SYSROOT=./$(LOCAL_SYSROOT) \
		--build-arg BINARY=./$(ATTESTATION_SERVER_BINARY) \
		--tag $(ATTESTATION_SERVER_IMAGE) \
		.

clean-sysroot:
	rm -rf "$(LOCAL_SYSROOT)"

clean:
	rm -rf \
		attestation-sdk \
		target
