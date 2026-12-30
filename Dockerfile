FROM rust:1.100.0-bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94 AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates/ crates/
COPY src/ src/
COPY specs/ specs/
RUN cargo build --locked --release && mkdir /data

FROM scratch AS linux-binary
COPY --from=build /build/target/release/azuifer /azuifer

FROM mcr.microsoft.com/azurelinux/distroless/base:3.0@sha256:785a3d183fc52f45827cd2fcccdb629362a3df9126f45db637942e59130fef7b AS runtime
COPY LICENSE-MIT LICENSE-APACHE /licenses/
USER 65532:65532
ENV AZUIFER_ADMIN_BIND=same
EXPOSE 10000-10005
HEALTHCHECK --interval=10s --timeout=5s --start-period=5s --retries=3 CMD ["/azuifer", "status", "--ready"]
ENTRYPOINT ["/azuifer"]
CMD ["serve", "--location", "/data"]

# The release image: the binaries from the Linux release archives.
FROM runtime AS prebuilt
ARG TARGETARCH
COPY --chmod=0755 prebuilt/linux/${TARGETARCH}/azuifer /azuifer
COPY --chown=65532:65532 prebuilt/data /data

FROM runtime AS source
COPY --from=linux-binary /azuifer /azuifer
COPY --from=build --chown=65532:65532 /data /data
