FROM debian:trixie-slim AS runtime
ARG SYSROOT
ARG BINARY=./target/release/attestation-server

WORKDIR /app

# COPY --from=builder /app/target/release/attestation-server /usr/local/bin/attestation-server
# COPY --from=builder /sysroot /sysroot

COPY ${SYSROOT}/lib /sysroot/lib
COPY ${BINARY} /attestation-server
COPY ./attestation-server/entrypoint.sh /entrypoint.sh

RUN apt-get update \
    && apt-get install -y \
    ca-certificates

RUN apt-get autoremove -y \
    && apt-get clean -y \
    && rm -rf /var/lib/apt/lists/* \
    && chmod +x /entrypoint.sh

# Keep legacy defaults so existing container environment overrides still work.
ENV ROCKET_ADDRESS=0.0.0.0
ENV ROCKET_PORT=8000
ENV LD_LIBRARY_PATH=/sysroot/lib
ENV NVIDIA_VISIBLE_DEVICES=all

EXPOSE 8000

ENTRYPOINT ["/entrypoint.sh"]
