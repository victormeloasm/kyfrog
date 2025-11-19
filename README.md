# KyFrog-1024-1103-Paranoid: A 325-bit Quantum-Secure Lattice KEM 🐸🔐

<p align="center">
  <img src="assets/logo.png" alt="KyFrog logo" width="260"/>
</p>

> **KyFrog-1024-1103-Paranoid** is an experimental, ultra-high-security lattice-based KEM and file-encryption tool, designed and implemented as a solo research project by **Víctor Duarte Melo (Independent Research)**.  
> It targets ~**325-bit** security against both classical and quantum adversaries, using a deliberately “overkill” parameter set and paranoid randomness / implementation choices.   

---

## Table of Contents

- [Motivation & Story](#motivation--story)
- [High-Level Overview](#high-level-overview)
- [Security & Parameters](#security--parameters)
  - [Core KyFrog Parameter Set](#core-kyfrog-parameter-set)
  - [Key Sizes](#key-sizes)
  - [Security Estimates](#security-estimates)
- [Implementation](#implementation)
  - [Languages, Toolchain & Dependencies](#languages-toolchain--dependencies)
  - [Randomness, DRBG & KDF](#randomness-drbg--kdf)
  - [File Encryption Layer (AES-256-GCM)](#file-encryption-layer-aes-256-gcm)
  - [KEM / Library API](#kem--library-api)
- [Repository Layout](#repository-layout)
- [Building KyFrog](#building-kyfrog)
- [Quick End-to-End Test](#quick-end-to-end-test)
- [CLI Usage](#cli-usage)
- [Benchmark & Hunter Data](#benchmark--hunter-data)
- [Design Goals & Non-Goals](#design-goals--non-goals)
- [Academic Context & Future Work](#academic-context--future-work)
- [Disclaimer](#disclaimer)

---

## Motivation & Story

KyFrog was born from a very simple idea:

> *“What if I stop trying to be ‘efficient enough for standards’ and instead design a paranoid lattice KEM that is brutally hard to break, then actually implement and benchmark it myself from end to end?”*

This project is:

- A **solo research effort**: design, Python prototypes, C++23 implementation, benchmarking scripts, and write-ups were all done by one person.
- Part of a broader personal exploration of **post-quantum cryptography**, especially LWE-based KEMs that could stand next to (or above) schemes like Kyber in terms of security margin—without worrying (yet) about NIST-style efficiency constraints.
- Meant to be **fully open**: every decision, parameter and script is visible and reproducible. There are no “black boxes” or proprietary components in the design.

The name **KyFrog** is a playful nod to Kyber, but the spirit is different: this is a frog that **prefers overkill**.

---

## High-Level Overview

KyFrog-1024-1103-Paranoid is:

- A **lattice-based public-key encryption / KEM-style primitive** over a simple LWE structure with:
  - Dimension **n = 1024**, module rank **k = 1**, and a relatively large modulus **q = 1103**.   
- Backed by:
  - **σₛ = 1.4**, **σₑ = 1.4** for secret and error distributions.   
  - A security estimate around **325.3 bits** *both* classically and under quantum attacks (LWE estimators).   
- Implemented in modern **C++23**, compiled with **clang++ + lld**, and using:
  - **libsodium** for system-grade randomness
  - **OpenSSL** for **AES-256-GCM**
  - **GMP / GMPXX** for exact arithmetic where needed

On top of the core KyFrog primitive, this repository also includes a **paranoid file encryption tool**:

- Uses a key derived from the KyFrog keypair to drive **AES-256-GCM** over arbitrary files (e.g., `arte.png`).
- Uses a simple custom file format:
  - Magic: `"KYFG"`
  - Version byte
  - 96-bit nonce
  - Ciphertext
  - 128-bit authentication tag

The result is both a **research KEM** and a **practical command-line file encryptor**.

---

## Security & Parameters

### Core KyFrog Parameter Set

From the keygen report (`kyfrog_paranoid_report.txt`):   

- **n** = 1024  
- **k** = 1  
- **q** = 1103  
- **σₛ (sigma_s)** = 1.4  
- **σₑ (sigma_e)** = 1.4  
- **α = σ / q** ≈ 0.0012692656  
- **bits_per_coeff** = 11 (since q < 2¹¹)

This is intentionally **“too large”** from a deployer’s point of view and **“nice and roomy”** from a security-research perspective.

### Key Sizes

From the report and summary:   

- Public key:
  - Internally: a 32-byte `seedA` and a vector `t` of length 1024 over `uint16`.
  - Packed size: **1440 bytes**.
- Secret key:
  - Internally: a vector `s` of length 1024 over `uint16`.
  - Packed size: **2048 bytes**.

In the C++ implementation, keys are exported as **custom PEM** with base64:

- `public.pem`  → `-----BEGIN KYFROG PARANOID PUBLIC KEY-----`
- `private.pem` → `-----BEGIN KYFROG PARANOID PRIVATE KEY-----`

### Security Estimates

Based on the Python tooling and LWE estimator integration, the chosen parameter set yields:   

- **Classical security ≈ 325.3 bits**
- **Quantum security ≈ 325.3 bits**

These numbers are far beyond standard 128-bit PQC targets, by design. KyFrog is experimental and intentionally **paranoid** in its security margin.

---

## Implementation

### Languages, Toolchain & Dependencies

The main implementation is in **C++23**, targeting Linux with:

- **Compiler:** `clang++` (tested with clang 20.x)
- **Linker:** `lld`
- **Flags:** `-std=c++23 -Ofast -march=native -mtune=native -flto -Wall -Wextra -Wpedantic -DNDEBUG`

External dependencies:

- [libsodium](https://libsodium.org/) – secure randomness and base64
- [OpenSSL](https://www.openssl.org/) – AES-256-GCM (EVP API)
- [GMP / GMPXX](https://gmplib.org/) – exact big integer arithmetic where needed

You can also build with `g++`, but the default and recommended toolchain is **clang++ + lld**.

### Randomness, DRBG & KDF

In the **original KyFrog Python pipeline** (keygen + Hunter), the randomness is structured as: :contentReference[oaicite:7]{index=7}  

- Base RNG: `libsodium.randombytes_buf` (with a Python fallback).
- **DRBG:** **CTR-DRBG AES-256** (NIST-style, seed length 48 bytes).
- **KDF:** **BLAKE3** to derive a master seed and per-component seeds from `seed_material`.

In the C++23 implementation:

- `seed_material` is 48 bytes, either:
  - Generated directly from `libsodium` (`randombytes_buf`), or
  - Supplied deterministically via `--seed` (hex).
- That `seed_material` is fed into the KyFrog core (`kyfrog_keygen_with_seed`) which internally instantiates its DRBGs and expands:
  - `seedA` for matrix A
  - noise for `s` and `e`

The design guarantees that:

- You can **reproduce a keypair deterministically** via `--seed HEX_96`.
- All randomness used for keygen is derived in a controlled, auditable way.

### File Encryption Layer (AES-256-GCM)

On top of the KEM-style primitive, KyFrog implements an authenticated file encryption layer:

- A **32-byte file key** is derived from `(public key, secret key)` via `kyfrog::derive_file_key(pk, sk)` inside the core library.
- Files are encrypted using **AES-256-GCM** (OpenSSL EVP interface).
- File format:

  ```text
  [0..3]   = "KYFG"              (magic)
  [4]      = 0x01                (version)
  [5..16]  = 96-bit nonce
  [...]    = ciphertext
  [last16] = GCM authentication tag
````

This is a **hybrid** design:

1. KyFrog keypair → long-term PQ key material.
2. Derived 256-bit symmetric key → AEAD for actual file data (AES-256-GCM).

### KEM / Library API

Even though the CLI focuses on “file encryption from disk”, the underlying C++ library exposes a proper KyFrog API (names may evolve slightly, but the core ideas are stable):

* **Key generation**

  ```cpp
  void kyfrog_keygen_with_seed(
      const std::array<std::uint8_t, 48> &seed_material,
      PublicKey &pk,
      SecretKey &sk,
      KeygenMeta &meta);
  ```

* **Serialization**

  ```cpp
  std::vector<std::uint8_t> serialize_public_key(const PublicKey &pk,
                                                 bool compressed);

  std::vector<std::uint8_t> serialize_secret_key(const SecretKey &sk);

  PublicKey deserialize_public_key(const std::vector<std::uint8_t> &buf,
                                   bool compressed);

  SecretKey deserialize_secret_key(const std::vector<std::uint8_t> &buf);
  ```

* **Keypair validation**

  ```cpp
  bool validate_keypair(const PublicKey &pk,
                        const SecretKey &sk,
                        std::string &reason_out);
  ```

* **File key derivation**

  ```cpp
  std::array<std::uint8_t, 32>
  derive_file_key(const PublicKey &pk, const SecretKey &sk);
  ```

Internally, the KyFrog core also supports KEM-style encapsulation/decapsulation primitives which can be used to design FO-CCA (Fujisaki-Okamoto) style constructions in future experiments.

---

## Repository Layout

Suggested layout:

```text
KyFrog/
  README.md
  Makefile
  assets/
    logo.png
  include/
    kyfrog_paranoid.hpp
    kyfrog_paranoid_params.hpp
  src/
    kyfrog_paranoid_core.cpp
    kyfrog_paranoid_main.cpp
  bin/
    kyfrog          # built binary (after `make`)
  tools/
    kyfrog_article_plots.py
    kyfrog_paranoid_report.txt
    kyfrog_runinfo.txt
    kyfrog_summary.txt
```

* `include/` – public headers for the KyFrog C++ core.
* `src/` – implementation files.
* `bin/` – contains the compiled `kyfrog` CLI tool.
* `tools/` – helper scripts and logs for the article.

---

## Building KyFrog

### Requirements

* `clang++` (recommended) or recent `g++` with C++23 support
* `lld` linker (recommended)
* Libraries:

  * `libsodium`
  * `openssl` (with dev headers)
  * `gmp` / `gmpxx`

On Debian/Ubuntu-like systems:

```bash
sudo apt-get install clang lld libsodium-dev libssl-dev \
                     libgmp-dev libgmpxx4ldbl
```

### Build

From the repository root:

```bash
make
```

This will:

* Compile all sources under `src/` with `-std=c++23 -Ofast -flto -march=native -mtune=native`
* Link with `lld`
* Produce the binary:

```text
bin/kyfrog
```

---

## Quick End-to-End Test

Assuming you have a test file `arte.png` in the repository root:

```bash
./bin/kyfrog --generate-keys
./bin/kyfrog --validate-keys            # should say "Keys are valid: OK"
./bin/kyfrog --crypt arte.png           # produces arte.png.kfenc
./bin/kyfrog --decrypt arte.png.kfenc   # recreates arte.png

# Optional: verify integrity using SHA-256
sha256sum arte.png > arte.png.sha256.before
./bin/kyfrog --crypt arte.png
./bin/kyfrog --decrypt arte.png.kfenc
sha256sum arte.png > arte.png.sha256.after
diff arte.png.sha256.before arte.png.sha256.after && echo "OK"
```

A small helper script like `quicktest.sh` can automate this and print:

> `[OK] KyFrog end-to-end test passed: decrypted == original.` ✅

---

## CLI Usage

The `kyfrog` binary exposes a minimal command-line interface focused on keys and file encryption:

```text
KyFrog-1024-1103-Paranoid (C++23)

Usage:
  kyfrog --generate-seed
  kyfrog --generate-keys [--seed HEX_96]
  kyfrog --validate-keys
  kyfrog --crypt   <file>
  kyfrog --decrypt <file>
```

### Commands

* `--generate-seed`
  Generates a fresh 48-byte seed (96 hex chars) for deterministic keygen.

* `--generate-keys`
  Generates a new KyFrog keypair and writes:

  * `public.pem`
  * `private.pem`

  Optional deterministic mode:

  ```bash
  kyfrog --generate-keys --seed <HEX_96>
  ```

* `--validate-keys`
  Reads `public.pem` and `private.pem` from the current directory and runs structural / consistency checks on the keypair.

* `--crypt <file>`
  Encrypts `<file>` using the KyFrog-derived key and AES-256-GCM, producing `<file>.kfenc`.

* `--decrypt <file>`
  Decrypts `<file>` (expected in KyFrog AES-GCM format).
  If the input ends in `.kfenc`, the suffix is stripped. Otherwise, `.dec` is appended.

---

## Benchmark & Hunter Data

KyFrog includes a separate “Hunter” component that explores parameter ranges and estimates failure probabilities using the underlying LWE structure.

The file `kyfrog_runinfo.txt` logs individual Hunter runs, including:

* Timestamp
* OS and compiler
* CPU model (e.g. **Ryzen 9 5950X, 32 logical cores**) 
* `(q_min, q_max)` parameter ranges
* Number of candidates found
* Elapsed time per run

A summary file `kyfrog_summary.txt` aggregates this data. For the Paranoid profile, it currently reports: 

* **16 runs** in total
* **6638 candidates** across all runs
* Average ≈ **414.9 candidates/run**
* Elapsed time per run:

  * Min ≈ **20.001 s**
  * Max ≈ **120.006 s**
  * Average ≈ **61.253 s**

This data was generated using the helper script `kyfrog_article_plots.py`, which can also produce CSVs and PNG plots (elapsed time per run, candidates vs `q` range, etc.) for inclusion in an academic article.

---

## Design Goals & Non-Goals

### Goals ✅

* **Paranoid security margin** (~325-bit classical and quantum).
* **Transparent, reproducible design**: all parameters, seeds, and scripts are visible and documented.
* **Clean C++23 implementation** with clear separation between:

  * KyFrog core (math, LWE structure, serialization)
  * CLI / file encryption (key/PEM handling + AES-GCM)
* **Deterministic reproducibility** via `--seed HEX_96`.
* **Article-friendly tooling**: logs, summaries, and plots suitable for a research paper.

### Non-Goals ❌

* Being “efficient enough” for NIST standardization.
* Being a drop-in replacement for production KEMs like Kyber.
* Providing any legal or regulatory guarantees (this is research code).

---

## Academic Context & Future Work

KyFrog-1024-1103-Paranoid is part of a broader exploration of:

* **LWE-based KEM design** with high security margins.
* Experimental parameter sets where we deliberately *overshoot* standard security levels.
* Robust **DRBG/KDF pipelines** combining system RNGs, CTR-DRBG AES-256, and cryptographic hash functions.
* Hybrid designs: KEM + AES-GCM as a reference “end-to-end” tool.

Planned / possible future work:

* Formal FO-CCA (Fujisaki-Okamoto) KEM interface exposed in the public C++ API.
* Additional parameter sets (e.g. 192-bit and 256-bit “reasonable” profiles) for comparison.
* More extensive estimator runs and cross-validation with independent tools.
* A full research paper detailing:

  * parameter selection rationale,
  * experimental results,
  * comparisons with existing schemes.




```
```
