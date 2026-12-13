# syntax=docker/dockerfile:1
# Change the complete tag+digest together when upgrading the build toolchain.
ARG RUST_IMAGE=rust:1.99.1-bookworm@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c
ARG RUNTIME_IMAGE=debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
FROM ${RUST_IMAGE} AS build
WORKDIR /source
COPY Cargo.toml Cargo.lock ./
COPY apps ./apps
COPY crates ./crates
RUN cargo build --locked --release --package gamja-controller \
    && install -D -m 0755 target/release/gamja-controller /out/gamja-controller \
    && strip /out/gamja-controller

FROM ${RUNTIME_IMAGE} AS runtime
RUN groupadd --gid 10001 gamja \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /var/lib/gamja --shell /usr/sbin/nologin gamja \
    && install -d -o 10001 -g 10001 -m 0750 /var/lib/gamja/controller /run/gamja \
    && install -d -m 0755 /etc/gamja-controller
ENV GLIBC_TUNABLES=glibc.malloc.arena_max=2:glibc.malloc.mmap_threshold=131072:glibc.malloc.trim_threshold=131072
COPY --from=build /out/gamja-controller /usr/local/bin/gamja-controller
USER 10001:10001
EXPOSE 7443 9090
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=10s --timeout=3s --start-period=15s --retries=3 \
    CMD ["/usr/local/bin/gamja-controller", "probe", "http://127.0.0.1:9090/readyz"]
ENTRYPOINT ["/usr/local/bin/gamja-controller"]
CMD ["serve", "/etc/gamja-controller/controller.json"]
