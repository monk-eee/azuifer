FROM rust:1.100.0-bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94 AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates/ crates/
COPY src/ src/
COPY specs/ specs/
RUN cargo build --locked --release && mkdir /data

FROM scratch AS linux-binary
COPY --from=build /build/target/release/azuifer /azuifer

FROM mcr.microsoft.com/azurelinux/distroless/base:3.0@sha256:84b96d08965f8a5ecd638076e9dc2e3e11ba306b980a6ab8882dd8110b08170a
COPY --from=linux-binary /azuifer /azuifer
COPY --from=build --chown=65532:65532 /data /data
COPY LICENSE-MIT LICENSE-APACHE /licenses/
USER 65532:65532
EXPOSE 10000-10005
HEALTHCHECK --interval=10s --timeout=5s --start-period=5s --retries=3 CMD ["/azuifer", "status", "--ready"]
ENTRYPOINT ["/azuifer"]
CMD ["serve", "--location", "/data"]
