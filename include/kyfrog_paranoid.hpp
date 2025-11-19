
// kyfrog_paranoid.hpp
//
// Public C++23 API for KyFrog-1024-1103-Paranoid lattice primitive.
// This file exposes:
//  - Parameters (KyFrogParams)
//  - Public / Secret key structures
//  - Deterministic and random keygen
//  - Binary (de)serialization
//  - Keypair validation
//  - File-key derivation (for AES-GCM file encryption)
//  - FO-style CCA-secure KEM on top of KyFrog (kem_encapsulate / kem_decapsulate)
//
// Dependencies (in .cpp):
//  - GMP / GMPXX
//  - libsodium
//  - OpenSSL (for AES and GCM)
//  - BLAKE3 C implementation

#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace kyfrog {

struct KyFrogParams {
    static constexpr int n = 1024;
    static constexpr int k = 1;
    static constexpr int q = 1103;
    static constexpr double sigma_s = 1.4;
    static constexpr double sigma_e = 1.4;
    static constexpr double classical_bits = 325.3;
    static constexpr double quantum_bits = 325.3;

    // Implemented in .cpp using GMP (mpz_sizeinbase)
    static int bits_per_coeff();     // ceil(log2(q))
    static int poly_bytes_u16();     // n * 2
    static int poly_bytes_packed();  // (n * bits_per_coeff + 7) / 8
};

struct PublicKey {
    // seedA is exactly 32 bytes
    std::array<std::uint8_t, 32> seedA{};
    // t has length n, coefficients in [0, q-1]
    std::vector<std::uint16_t> t;
};

struct SecretKey {
    // s has length n, coefficients in [0, q-1]
    std::vector<std::uint16_t> s;
};

struct KeygenMeta {
    std::array<std::uint8_t, 48> seed_material{}; // RNG entropy → DRBG root
    std::array<std::uint8_t, 32> master_seed{};   // DRBG root output
    std::array<std::uint8_t, 32> seedA{};         // KDF(master_seed, "KyFrog-seedA")
    std::array<std::uint8_t, 32> seed_s{};        // KDF(master_seed, "KyFrog-seed-s")
    std::array<std::uint8_t, 32> seed_e{};        // KDF(master_seed, "KyFrog-seed-e")
};

// Deterministic keygen from fixed 48-byte seed_material.
void kyfrog_keygen_with_seed(const std::array<std::uint8_t, 48> &seed_material,
                             PublicKey &pk,
                             SecretKey &sk,
                             KeygenMeta &meta);

// Random keygen using libsodium as entropy source.
// REQUIREMENT: sodium_init() must have been called successfully.
void kyfrog_keygen_random(PublicKey &pk,
                          SecretKey &sk,
                          KeygenMeta &meta);

// Binary serialization for storage / interoperability.
// - Public key: seedA (32 bytes) + t packed in bits_per_coeff bits/coeff.
// - Secret key: s as 1024 x uint16_t (little-endian) = 2048 bytes.
std::vector<std::uint8_t> serialize_public_key(const PublicKey &pk,
                                               bool packed = true);

std::vector<std::uint8_t> serialize_secret_key(const SecretKey &sk);

// Binary deserialization.
PublicKey deserialize_public_key(const std::vector<std::uint8_t> &data,
                                 bool packed = true);

SecretKey deserialize_secret_key(const std::vector<std::uint8_t> &data);

// Validate that (pk, sk) looks like a genuine KyFrog-1024-1103-Paranoid pair:
// - sizes and ranges
// - recompute A from seedA, check that t ≈ A*s + e with e small.
bool validate_keypair(const PublicKey &pk,
                      const SecretKey &sk,
                      std::string &reason);

// Derive a 256-bit file key from (pk, sk) using BLAKE3:
//   file_key = BLAKE3("KyFrog-FileKey" || serialize(pk) || serialize(sk)).
std::array<std::uint8_t, 32> derive_file_key(const PublicKey &pk,
                                             const SecretKey &sk);

// =================== KEM (FO-style CCA on top of KyFrog) ===================
// KEM ciphertext format (binary, little-endian):
//   magic[4]   = "KFKC"
//   version    = 0x01
//   nbits      = 256 (uint32_le)
//   then for each bit i in [0, nbits):
//       u_i: n * uint16_t  (2048 bytes)
//       v_i: uint16_t      (2 bytes)
// Total size = 4 + 1 + 4 + 256 * (2048 + 2) bytes.
//
// KEM.Encaps(pk) -> (ct, ss):
//   - Generates random m (256-bit)
//   - Derives deterministic coins from BLAKE3(pk || m)
//   - Encrypts each bit of m using a Regev-style LWE PKE
//   - Shared secret ss = BLAKE3("KyFrog-KEM-SS" || m || H(ct))
//
// KEM.Decaps(pk, sk, ct) -> (valid, ss):
//   - Decrypts all bits to obtain m'
//   - Re-encrypts deterministically to ct'
//   - If ct' == ct:     ss = BLAKE3("KyFrog-KEM-SS" || m' || H(ct))
//     else (fallback):  ss = BLAKE3("KyFrog-KEM-SS-fail" || z || H(ct))
//                       where z = BLAKE3("KyFrog-KEM-fallback" || serialize(sk)).
//   - Returns true if FO check passed, false otherwise (but ss is always filled).

bool kem_encapsulate(const PublicKey &pk,
                     std::vector<std::uint8_t> &ciphertext,
                     std::array<std::uint8_t, 32> &shared_key);

bool kem_decapsulate(const PublicKey &pk,
                     const SecretKey &sk,
                     const std::vector<std::uint8_t> &ciphertext,
                     std::array<std::uint8_t, 32> &shared_key,
                     bool &valid);

} // namespace kyfrog
