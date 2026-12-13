# syntax=docker/dockerfile:1
# gamja-console-admin (#718). Admin Console: only the dist-admin bundle and the `admin` feature build, zero User Portal UI or User Rust code.
# Change the complete tag+digest together when upgrading the build toolchain.
ARG NODE_IMAGE=node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb
ARG RUST_IMAGE=rust:1.99.1-bookworm@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c
ARG RUNTIME_IMAGE=debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc

FROM ${NODE_IMAGE} AS web-build
WORKDIR /source/crates/dashboard/web
COPY crates/dashboard/web/package.json crates/dashboard/web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY crates/dashboard/web/ ./
RUN npm run build:admin

FROM ${RUST_IMAGE} AS build
WORKDIR /source
COPY Cargo.toml Cargo.lock ./
COPY apps ./apps
COPY crates ./crates
COPY --from=web-build /source/crates/dashboard/ui/dist-admin ./crates/dashboard/ui/dist-admin
RUN cargo build --locked --release --package gamja-console --no-default-features --features admin --bin gamja-console-admin \
    && install -D -m 0755 target/release/gamja-console-admin /out/gamja-console-admin \
    && strip /out/gamja-console-admin

FROM ${RUNTIME_IMAGE} AS runtime
RUN apt-get update \
    && apt-get install --yes --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 gamja \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /run/gamja --shell /usr/sbin/nologin gamja \
    && install -d -o 10001 -g 10001 -m 0750 /run/gamja/pki \
    && install -d -m 0755 /etc/gamja
ENV GLIBC_TUNABLES=glibc.malloc.arena_max=2:glibc.malloc.mmap_threshold=131072:glibc.malloc.trim_threshold=131072
COPY --from=build /out/gamja-console-admin /usr/local/bin/gamja-console-admin
USER 10001:10001
EXPOSE 8080 9090
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=3 \
    CMD ["/usr/local/bin/gamja-console-admin", "probe", "http://127.0.0.1:9090/readyz"]
ENTRYPOINT ["/usr/local/bin/gamja-console-admin"]
CMD ["serve"]
