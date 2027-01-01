# The path is kept as /x86_64-sysroot for compatibility.
ARG SYSROOT=/x86_64-sysroot
# Leave empty to build the sysroot for the host architecture. Set these to
# cross-compile an x86_64 sysroot on another host, for example on ARM64:
#   TARGET_TRIPLE=x86_64-linux-
#   OPENSSL_TARGET=linux-generic64
#   RUST_TARGET=x86_64-unknown-linux-gnu
ARG TARGET_TRIPLE=
ARG OPENSSL_TARGET=
ARG RUST_TARGET=
FROM mcr.microsoft.com/devcontainers/rust:2-bookworm AS sysroot-builder

ARG SYSROOT
ARG TARGET_TRIPLE
ARG OPENSSL_TARGET
ARG RUST_TARGET
ENV SYSROOT=${SYSROOT}
ENV OPENSSL_VER=3.5.3
ENV ZLIB_VER=1.3.2
ENV CURL_VER=8.7.1
ENV LIBTOOL_VER=2.4.7
ENV LIBXML2_VER=2.9.14
ENV LIBXSLT_VER=1.1.39
ENV XMLSEC_VER=1.3.9
ENV TPM2TSS_VER=4.1.3

RUN apt-get update \
    && apt-get install -qyy --no-install-recommends \
    gcc \
    g++ \
    pkg-config \
    make \
    autoconf \
    automake \
    autoconf-archive \
    cmake \
    clang \
    libclang-dev \
    pkgconf \
    acl \
    libtool \
    && if [ -n "${TARGET_TRIPLE}" ]; then \
        apt-get install -qyy --no-install-recommends \
            "gcc-${TARGET_TRIPLE}gnu" \
            "g++-${TARGET_TRIPLE}gnu"; \
    fi
# libltdl-dev \

ENV PKG_CONFIG_PATH="${SYSROOT}/lib/pkgconfig:${SYSROOT}/share/pkgconfig"
ENV LD_LIBRARY_PATH="${SYSROOT}/lib"

RUN wget \
    -O/tmp/openssl-${OPENSSL_VER}.tar.gz \
    https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VER}/openssl-${OPENSSL_VER}.tar.gz \
    && cd /tmp \
    && tar xvf /tmp/openssl-${OPENSSL_VER}.tar.gz \
    && cd openssl-${OPENSSL_VER} \
    && ./Configure ${OPENSSL_TARGET} \
    --prefix=${SYSROOT} \
    --libdir=lib \
    ${TARGET_TRIPLE:+--cross-compile-prefix=${TARGET_TRIPLE}gnu-} \
    && make -j$(nproc) \
    && make install \
    && rm -rf \
    /tmp/openssl-${OPENSSL_VER} \
    /tmp/openssl-${OPENSSL_VER}.tar.gz

RUN wget \
    https://github.com/madler/zlib/releases/download/v${ZLIB_VER}/zlib-${ZLIB_VER}.tar.gz \
    -O /tmp/zlib-${ZLIB_VER}.tar.gz \
    && cd /tmp \
    && tar xvf zlib-${ZLIB_VER}.tar.gz \
    && cd zlib-${ZLIB_VER} \
    && if [ -n "${TARGET_TRIPLE}" ]; then \
        CC="${TARGET_TRIPLE}gnu-gcc" CHOST="${TARGET_TRIPLE}gnu" \
            ./configure --prefix=${SYSROOT}; \
    else \
        ./configure --prefix=${SYSROOT}; \
    fi \
    && make -j$(nproc) \
    && make install \
    && rm -rf /tmp/zlib-${ZLIB_VER} /tmp/zlib-${ZLIB_VER}.tar.gz

RUN wget \
    https://curl.se/download/curl-${CURL_VER}.tar.gz \
    -O /tmp/curl-${CURL_VER}.tar.gz \
    && cd /tmp \
    && tar xvf curl-${CURL_VER}.tar.gz \
    && cd curl-${CURL_VER} \
    && CPPFLAGS="-I${SYSROOT}/include" LDFLAGS="-L${SYSROOT}/lib" ./configure \
    --prefix=${SYSROOT} \
    ${TARGET_TRIPLE:+--host=${TARGET_TRIPLE}gnu} \
    --with-ssl=${SYSROOT} \
    --with-ca-bundle=/etc/ssl/certs/ca-certificates.crt \
    --disable-ldap \
    --disable-shared \
    --enable-static \
    && make -j$(nproc) \
    && make install \
    && rm -rf /tmp/curl-${CURL_VER} /tmp/curl-${CURL_VER}.tar.gz

RUN \
    wget https://ftp.gnu.org/gnu/libtool/libtool-${LIBTOOL_VER}.tar.gz \
    -O /tmp/libtool-${LIBTOOL_VER}.tar.gz \
    && cd /tmp \
    && tar xvf libtool-${LIBTOOL_VER}.tar.gz \
    && cd libtool-${LIBTOOL_VER} \
    && ./configure --prefix=${SYSROOT} \
    ${TARGET_TRIPLE:+--host=${TARGET_TRIPLE}gnu} \
    && make -j$(nproc) \
    && make install \
    && rm -rf /tmp/libtool-${LIBTOOL_VER} /tmp/libtool-${LIBTOOL_VER}.tar.gz

# nvat-rs build
RUN \
    git clone https://gitlab.gnome.org/GNOME/libxml2.git \
    -b v${LIBXML2_VER} /tmp/libxml2 \
    && cd /tmp/libxml2 \
    && CFLAGS=-fPIC ./autogen.sh \
    --prefix=${SYSROOT} \
    ${TARGET_TRIPLE:+--host=${TARGET_TRIPLE}gnu} \
    --enable-static --disable-shared \
    --with-lzma=no --with-zlib=no \
    && PATH="${SYSROOT}/bin:$PATH" make -j$(nproc) \
    && make install \
    && rm -rf /tmp/libxml2

RUN \
    git clone https://gitlab.gnome.org/GNOME/libxslt.git -b v${LIBXSLT_VER} \
    /tmp/libxslt \
    && cd /tmp/libxslt \
    && ./autogen.sh \
    --prefix=${SYSROOT} \
    ${TARGET_TRIPLE:+--host=${TARGET_TRIPLE}gnu} \
    --with-python=no --enable-shared --enable-static \
    && make -j$(nproc) \
    && make install \
    && rm -rf /tmp/libxslt

RUN \
    wget \
    https://github.com/lsh123/xmlsec/releases/download/${XMLSEC_VER}/xmlsec1-${XMLSEC_VER}.tar.gz \
    -O/tmp/xmlsec1-${XMLSEC_VER}.tar.gz \
    && cd /tmp \
    && tar xvf xmlsec1-${XMLSEC_VER}.tar.gz \
    && cd xmlsec1-${XMLSEC_VER} \
    && ./configure \
    --prefix=${SYSROOT} \
    ${TARGET_TRIPLE:+--host=${TARGET_TRIPLE}gnu} \
    --with-libltdl=${SYSROOT} --enable-static \
    --enable-crypto-dl=no --with-default-crypto=openssl --with-openssl=${SYSROOT} \
    && make -j$(nproc) \
    && make install \
    && rm -rf \
    /tmp/xmlsec1-${XMLSEC_VER} \
    /tmp/xmlsec1-${XMLSEC_VER}.tar.gz

RUN \
    wget \
    https://github.com/tpm2-software/tpm2-tss/releases/download/${TPM2TSS_VER}/tpm2-tss-${TPM2TSS_VER}.tar.gz \
    -O /tmp/tpm2-tss-${TPM2TSS_VER}.tar.gz \
    && cd /tmp \
    && tar xvf tpm2-tss-${TPM2TSS_VER}.tar.gz \
    && cd tpm2-tss-${TPM2TSS_VER} \
    && CC=${TARGET_TRIPLE:+${TARGET_TRIPLE}gnu-}gcc \
    CXX=${TARGET_TRIPLE:+${TARGET_TRIPLE}gnu-}g++ \
    CFLAGS=-fPIC ./configure \
    --prefix=${SYSROOT} \
    ${TARGET_TRIPLE:+--host=${TARGET_TRIPLE}gnu} \
    --with-crypto=ossl \
    --disable-fapi \
    --disable-policy \
    --disable-doxygen-doc \
    --enable-static \
    --enable-shared \
    && make -j$(nproc) \
    && make install \
    && test -f ${SYSROOT}/lib/libtss2-esys.a \
    && test -f ${SYSROOT}/lib/pkgconfig/tss2-esys.pc \
    && test -f ${SYSROOT}/lib/libtss2-tcti-device.so \
    && test -f ${SYSROOT}/lib/libtss2-tcti-device.so.0 \
    && mv ${SYSROOT}/lib/libtss2-esys.a ${SYSROOT}/lib/libtss2-esys-real.a \
    && printf '%s\n' \
    'GROUP ( libtss2-esys-real.a libtss2-sys.a libtss2-mu.a libtss2-tctildr.a libtss2-rc.a )' \
    > ${SYSROOT}/lib/libtss2-esys.a \
    && rm -rf /tmp/tpm2-tss-${TPM2TSS_VER} /tmp/tpm2-tss-${TPM2TSS_VER}.tar.gz

FROM scratch AS sysroot-export
ARG SYSROOT
COPY --from=sysroot-builder ${SYSROOT}/ /

FROM sysroot-builder AS development

ARG RUST_TARGET
COPY rust-toolchain.toml /tmp/rust-toolchain.toml
RUN cd /tmp \
    && cargo --version \
    && rustup default "$(rustup show active-toolchain | awk '{print $1}')" \
    && rm rust-toolchain.toml
RUN if [ -n "${RUST_TARGET}" ]; then rustup target add "${RUST_TARGET}"; fi

RUN chmod -R a+rwX "${SYSROOT}"

RUN \
    curl -fsSL https://download.docker.com/linux/debian/gpg \
    -o /etc/apt/keyrings/docker.asc \
    && chmod a+r /etc/apt/keyrings/docker.asc \
    && tee /etc/apt/sources.list.d/docker.sources <<EOF \
    && apt-get update \
    && apt-get install -y \
    docker-ce-cli

Types: deb
URIs: https://download.docker.com/linux/debian
Suites: $(. /etc/os-release && echo "$VERSION_CODENAME")
Components: stable
Signed-By: /etc/apt/keyrings/docker.asc
EOF

RUN apt-get autoremove -y \
    && apt-get clean -y \
    && rm -rf /var/lib/apt/lists/*
