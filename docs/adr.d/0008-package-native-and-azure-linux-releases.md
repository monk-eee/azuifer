# ADR-0008: Package native and Azure Linux releases

- **Status:** Accepted

## Context

Azure Linux is the main container runtime, but contributors also need a native binary. A Linux executable linked to a recent glibc would make working on older distributions unnecessarily hard.

## Decision and scope

Build a static Linux executable for x64 and ARM64. Use it both for the portable Linux archive and as the entry point in the non-root Azure Linux image. Build macOS and Windows binaries on native runners for each architecture. A matching version tag may publish the complete archive set, license texts, checksums, Cargo dependency SBOM, and signed build provenance, followed by the versioned multi-architecture Azure Linux OCI image (`linux/amd64` and `linux/arm64`, built on native Linux runners without overwriting `latest`) to the repository's GitHub Container Registry (`ghcr.io/<owner>/<repo>:<version>`) with BuildKit SBOM, provenance, and signed GitHub build provenance. An explicitly configured Docker Hub repository may also receive the versioned OCI image. A manual workflow run previews artifacts without publishing them to GitHub Releases or any container registry.

## Alternatives and consequences

Depending on a recent glibc would reduce build setup but narrow Linux portability. A separate `.deb` or `.rpm` per distribution would add packaging and maintenance work before the project has a stable release contract. Standalone archives cover more local environments with fewer packaging paths, but users manage installation. Build attestation is not operating-system code signing or macOS notarization. Building each Linux architecture natively for GHCR and assembling the OCI index avoids QEMU emulation overhead during Rust release compilation; personal GitHub accounts still need a one-time package visibility change to Public on the first GHCR publish.

## Verification criteria

- Extract and run the Linux binary without its build toolchain on Debian, Ubuntu, Alpine, and Red Hat UBI. Run the macOS and Windows binaries on the matching native runners.
- Every archive contains the compiled executable and both license texts. The release rejects a mismatched tag or an incomplete artifact set before publication.
- The Azure Linux image starts as non-root with read-only root and a writable data mount. A matching version tag publishes x64/ARM64 variants under the immutable version tag to GHCR (and to Docker Hub when explicitly configured) with image SBOM and provenance attestations, while `workflow_dispatch` publishes nothing.
