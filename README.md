# QG-HashCheck

A small, dependency-light command-line utility for calculating and verifying file digests.

## Features

- SHA-256 and SHA-512.
- Streaming file reads with a fixed 64 KiB buffer.
- Retries interrupted read operations.
- Checksum verification with meaningful process exit codes.
- No network access, telemetry, or input-file modification.
- Automated tests and cross-platform CI.

## Requirements

- Rust 1.70 or newer.
- Cargo.

## Build

```sh
cargo build --release
```

The executable is created at `target/release/qg-hashcheck` (`qg-hashcheck.exe` on Windows).

## Usage

Calculate a digest:

```sh
qg-hashcheck sha256 ./archive.zip
qg-hashcheck sha512 ./archive.zip
```

Verify a digest:

```sh
qg-hashcheck verify sha256 ./archive.zip ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

The verification command exits with:

- `0` when the checksum matches.
- `1` when the checksum does not match.
- `2` for invalid arguments or file/I/O errors.

## Test

```sh
cargo test
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
```

## Security notes

QG-HashCheck uses SHA-2 implementations from the Rust `sha2` crate. Files are read incrementally, so memory use does not grow with file size.

A matching digest means the file contents match the supplied expected digest. It does not identify the creator or prove the origin of a file. Obtain the expected checksum through a trusted, independent channel or use a digital signature when authenticity is required.

SHA-256 and SHA-512 are cryptographic hash functions, not encryption. This tool does not encrypt, modify, or delete files.

## License

Apache-2.0. See [LICENSE](LICENSE).
