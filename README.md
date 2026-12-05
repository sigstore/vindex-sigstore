# vindex-sigstore (Experimental)

`vindex-sigstore` packages the [Verifiable Index (`vindexd`)](https://github.com/transparency-dev/incubator/tree/main/vindex) daemon and Sigstore's Rekor Identity Monitor WebAssembly mapping functions (`mapper-hashedrekordv002.wasm` and `mapper-identityv001.wasm`) as independent, separately verifiable artifacts.

## Architecture & Published Artifacts

This repository builds and publishes separate artifacts for `vindexd` and each Rekor shard `MapFn` so that `vindexd` can be upgraded independently of the immutable `.wasm` modules, and external auditors can download and verify each `.wasm` binary directly:

1. **Rekor v2 `hashedrekord v0.0.2` MapFn (`mapper-hashedrekordv002.wasm` & `ghcr.io/sigstore/vindex-sigstore/mapfn-hashedrekordv002`)**
   * Reproducibly compiles `./mapfn/hashedrekordv002` + `./pkg/mapper/hashedrekord` (`GOOS=wasip1 GOARCH=wasm CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-buildid=" -buildmode=c-shared`).
   * Published as a raw `mapper-hashedrekordv002.wasm` (+ `.sha256`) release/workflow artifact with a SLSA build provenance attestation (`gh attestation verify mapper-hashedrekordv002.wasm --repo sigstore/vindex-sigstore`), and packaged at `/mapper.wasm` inside `ghcr.io/sigstore/vindex-sigstore/mapfn-hashedrekordv002`.

2. **Rekor PQC `identity v0.0.1` MapFn (`mapper-identityv001.wasm` & `ghcr.io/sigstore/vindex-sigstore/mapfn-identityv001`)**
   * Reproducibly compiles `./mapfn/identityv001` + `./pkg/mapper/identity` for C2SP `idleaf-tlog` version `0x01` binary leaves.
   * Published as a raw `mapper-identityv001.wasm` (+ `.sha256`) release/workflow artifact with SLSA provenance (`gh attestation verify mapper-identityv001.wasm --repo sigstore/vindex-sigstore`), and packaged at `/mapper.wasm` inside `ghcr.io/sigstore/vindex-sigstore/mapfn-identityv001`.

3. **`ghcr.io/sigstore/vindex-sigstore/vindexd` (`Dockerfile`)**
   * Compiles `vindexd` from `github.com/transparency-dev/incubator/vindex/cmd/vindexd` without baking in a `.wasm` file, consuming `/etc/vindex/mapper.wasm` from the mounted `mapfn-*` volume (via a Kubernetes 1.33+ OCI `image` volume of the published `mapfn-*` image, or a Docker Compose / `initContainer` copy from the `local-deploy` target of `Dockerfile.mapfn`).
   * Runs unprivileged as `nonroot` (`65532:65532`) on `gcr.io/distroless/static-debian13:nonroot` (`deploy` target), with `local-deploy` and `debug` (`dlv`) stages for local development.
   * Pre-creates `/mnt/disks/data`, `/mnt/disks/mpt`, and `/etc/vindex` owned by `65532:65532` across **two separate Persistent SSD mounts** (`pd-ssd` / `pd-balanced` / `hyperdisk-balanced`):
     * **Disk 1 (`/mnt/disks/data`):** PebbleDB (`--db_path=/mnt/disks/data/pebble`), Output Log (`--output_log_dir=/mnt/disks/data/outlog`), and Tile Cache (`--tile_cache_dir=/mnt/disks/data/tiles`).
     * **Disk 2 (`/mnt/disks/mpt`):** Merkle Patricia Trie (`--mpt_dir=/mnt/disks/mpt/tree`, storing `mpt.tree1`, `mpt.tree2`, and `mpt.disk`).

---

## Canonical Key Format & Query Modes

No normalization (such as lowercasing or whitespace trimming) is applied by either `MapFn`; clients query exact values.

The `hashedrekord` `MapFn` percent-encodes every byte of a key outside printable non-whitespace ASCII (`0x21`–`0x7E`) as `%XX` with uppercase hex, so `alice smith@example.com` is indexed as `alice%20smith@example.com:<issuer>` and `é` as `%C3%A9`. A literal `%` is left as is. Clients must apply the same encoding to the keys and prefixes they query. A key that is empty, or longer than 1024 bytes after encoding, is not indexed.

The `hashedrekord` `MapFn` indexes a URI SAN as Go's `net/url` re-serializes it, which is the form `rekor-monitor` matches today. For most URIs this is the string in the certificate, but a character that `net/url` escapes is indexed in its escaped form, so a literal `|` is indexed as `%7C`.

Both `MapFn`s limit the output of one leaf (`pkg/mapper/limit`). A leaf is not indexed at all if its keys take more than 16,379 bytes of output, where each emitted key, repeats included, takes its length plus 4 bytes. The VIndex SDK writes the keys of a bundle of up to 256 leaves to one 4 MiB buffer, and VIndex halts if a bundle overflows it; with this limit no bundle can.

### 1. `hashedrekord v0.0.2` (`pkg/mapper/hashedrekord`)

| Subject Type | Emitted Canonical Key | Exact Point Lookup (`GET /keys?key=<key>`) | Prefix Lookup (`GET /keys?prefix=<prefix>`) |
| :--- | :--- | :--- | :--- |
| **Email SAN** | `<email>:<issuer>` | `alice@example.com:https://accounts.google.com` | Any issuer: `alice@example.com:` |
| **URI SAN** | `<uri>:<issuer>` | `https://github.com/org/repo/.github/workflows/release.yml@refs/tags/v1.0.0:https://token.actions.githubusercontent.com` | Any issuer: `<full_uri>:`<br>All refs for workflow: `https://github.com/org/repo/.github/workflows/release.yml@`<br>All workflows in repo: `https://github.com/org/repo/` |
| **Fulcio extension** | `<claim_name>:<value>:<issuer>` | `source-repository-uri:https://github.com/org/repo:https://token.actions.githubusercontent.com` | Any issuer: `source-repository-uri:https://github.com/org/repo:`<br>All repos in org: `source-repository-uri:https://github.com/org/` |
| **Public Key** | `hex(SHA256(spki_der))` | `<64-char hex>` | Short hex prefix |

Fulcio extensions are keyed by claim name, not by OID. The indexed claims and their OIDs are defined once in `pkg/mapper/claim` and shared with the `identity v0.0.1` MapFn. The indexed extensions are `build-signer-uri` (`1.3.6.1.4.1.57264.1.9`), `source-repository-uri` (`.1.12`), `source-repository-identifier` (`.1.15`), `source-repository-owner-uri` (`.1.16`), `source-repository-owner-identifier` (`.1.17`), and `build-config-uri` (`.1.18`).

### 2. `identity v0.0.1` (`pkg/mapper/identity`)

| Subject Type | Emitted Canonical Key | Client Lookup Construction (`H2(x) = hex(SHA256(SHA256(x)))`) | Any-Issuer Prefix Lookup (`GET /keys?prefix=<prefix>`) |
| :--- | :--- | :--- | :--- |
| **OIDC Identity** | `hex(VH[identity]):hex(VH[issuer])` | `H2(<identity>):H2(<issuer>)` | `H2(<identity>):` |
| **OIDC Claim** *(6 allowlisted)* | `hex(KH[claim]):hex(VH[claim]):hex(VH[issuer])` | `H2(<claim_name>):H2(<value>):H2(<issuer>)` | `H2(<claim_name>):H2(<value>):` |
| **Public Key** | `hex(SHA256(receipt_type \|\| leaf_owner))` | `hex(SHA256(0x06 \|\| raw_public_key))` for a raw 1,312-byte ML-DSA-44 public key | N/A |

Allowlisted `identity v0.0.1` claim names: `build-signer-uri`, `source-repository-uri`, `source-repository-identifier`, `source-repository-owner-uri`, `source-repository-owner-identifier`, `build-config-uri`.

---

## Building Locally

```bash
# Build bin/mapper-hashedrekordv002.wasm, bin/mapper-identityv001.wasm, and bin/vindexd
make all

# Build only the WebAssembly MapFns (wasip1/wasm)
make wasm

# Run the unit tests, and run each MapFn as WebAssembly in the VIndex WASM host
make test

# Generate an ML-DSA-44 Note signing and verification keypair for the Output Log
make keygen
# Or specify a custom origin:
make keygen ORIGIN=my.vindex.org
# Or generate an Ed25519 keypair:
make keygen ALG=ed25519

# Build Docker images (vindexd, mapfn-hashedrekordv002, and mapfn-identityv001)
make docker-build
```

## Local Deployment with Docker Compose

Run `docker compose up --build`, setting `OUTPUT_LOG_SIGNER_KEY` and `MAPFN_TYPE`, to populate `vindex_wasm` and start `vindexd`. `MAPFN_TYPE` is required and must match the input log: `hashedrekordv002` for a Rekor v2 shard or `identityv001` for a Rekor PQC shard. The `INPUT_LOG_*` variables default to the Rekor PQC staging shard `pqc27-a1.us-east4.rekor.sigstage.dev`. The Output Log origin is the name in the signer key, which is the `ORIGIN` passed to `make keygen`:

```bash
MAPFN_TYPE=identityv001 OUTPUT_LOG_SIGNER_KEY="PRIVATE+KEY+..." docker compose up --build

# Or for a hashedrekord v0.0.2 (Rekor v2) shard:
MAPFN_TYPE=hashedrekordv002 \
INPUT_LOG_URL="https://log2025-1.rekor.sigstore.dev/api/v2" \
INPUT_LOG_ORIGIN="log2025-1.rekor.sigstore.dev" \
INPUT_LOG_PUBKEY="log2025-1.rekor.sigstore.dev+cf119915+AbfK5adZJxsI323FwGD2AJJ9F4i89cfDuLdGJBIYntuO" \
OUTPUT_LOG_SIGNER_KEY="PRIVATE+KEY+..." \
docker compose up --build
```

To bind-mount two specific host disks instead of Docker-managed named volumes, ensure the host mountpoints are owned by `65532:65532` and pass `DATA_DISK_PATH` and `MPT_DISK_PATH`:

```bash
sudo chown 65532:65532 /mnt/disks/ssd0 /mnt/disks/ssd1
DATA_DISK_PATH=/mnt/disks/ssd0 \
MPT_DISK_PATH=/mnt/disks/ssd1 \
MAPFN_TYPE=identityv001 \
OUTPUT_LOG_SIGNER_KEY="PRIVATE+KEY+..." \
docker compose up --build
```
