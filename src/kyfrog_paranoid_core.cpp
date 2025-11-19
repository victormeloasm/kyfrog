// kyfrog_paranoid_core.cpp
//
// Core implementation for KyFrog-1024-1103-Paranoid lattice primitive.
//
// Provides:
//  - GMP-based parameter helpers (bits_per_coeff, etc.)
//  - BLAKE2b-based KDF (libsodium crypto_generichash)
//  - CTR-DRBG AES-256 (SP 800-90A style)
//  - Discrete Gaussian sampler (sigma=1.4) via precomputed table
//  - Matrix expansion A from seedA
//  - Key generation, (de)serialization, validation
//  - File-key derivation
//  - FO-style CCA KEM (kem_encapsulate / kem_decapsulate)
//
// This file depends on:
//  - gmpxx
//  - libsodium
//  - OpenSSL EVP (AES-256-ECB for DRBG, AES-256-GCM for file crypto)

#include "kyfrog_paranoid.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>
#include <cmath>

#include <gmpxx.h>
#include <sodium.h>
#include <openssl/evp.h>

namespace kyfrog {

// ====================== KyFrogParams (GMP-based) ======================

int KyFrogParams::bits_per_coeff() {
    mpz_class q_minus_one = mpz_class(q) - 1;
    int bits = mpz_sizeinbase(q_minus_one.get_mpz_t(), 2);
    return bits;
}

int KyFrogParams::poly_bytes_u16() {
    return n * 2;
}

int KyFrogParams::poly_bytes_packed() {
    int bits = n * bits_per_coeff();
    return (bits + 7) / 8;
}

// ====================== Internal helpers ======================

namespace detail {

// ---------- BLAKE2b (libsodium) KDF ----------
// kdf(label, key, outlen) = BLAKE2b(label || key)[:outlen]

inline std::vector<std::uint8_t> kdf_blake2b(const std::string &label,
                                             const std::uint8_t *key,
                                             std::size_t key_len,
                                             std::size_t outlen) {
    if (outlen == 0 || outlen > crypto_generichash_BYTES_MAX) {
        throw std::runtime_error("kdf_blake2b: invalid outlen");
    }
    if (sodium_init() < 0) {
        throw std::runtime_error("kdf_blake2b: sodium_init failed");
    }

    std::vector<std::uint8_t> out(outlen);
    crypto_generichash_state state;
    if (crypto_generichash_init(&state, nullptr, 0, outlen) != 0) {
        throw std::runtime_error("kdf_blake2b: init failed");
    }
    if (crypto_generichash_update(
            &state,
            reinterpret_cast<const unsigned char *>(label.data()),
            label.size()) != 0) {
        throw std::runtime_error("kdf_blake2b: update(label) failed");
    }
    if (crypto_generichash_update(
            &state,
            key,
            key_len) != 0) {
        throw std::runtime_error("kdf_blake2b: update(key) failed");
    }
    if (crypto_generichash_final(&state, out.data(), outlen) != 0) {
        throw std::runtime_error("kdf_blake2b: final failed");
    }

    return out;
}

// Convenience: hash arbitrary buffer into 32 bytes.
inline std::array<std::uint8_t, 32> hash32_blake2b(const std::string &label,
                                                   const std::uint8_t *data,
                                                   std::size_t len) {
    auto v = kdf_blake2b(label, data, len, 32);
    std::array<std::uint8_t, 32> out{};
    std::memcpy(out.data(), v.data(), 32);
    return out;
}

// ---------- AES-256-ECB single-block ----------

inline void aes256_ecb_encrypt_block(const std::uint8_t key[32],
                                     const std::uint8_t in[16],
                                     std::uint8_t out[16]) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        throw std::runtime_error("EVP_CIPHER_CTX_new failed");
    }

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_ecb(), nullptr, key, nullptr) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("EVP_EncryptInit_ex failed");
    }

    EVP_CIPHER_CTX_set_padding(ctx, 0);

    int out_len1 = 0;
    if (EVP_EncryptUpdate(ctx, out, &out_len1, in, 16) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("EVP_EncryptUpdate failed");
    }

    int out_len2 = 0;
    if (EVP_EncryptFinal_ex(ctx, out + out_len1, &out_len2) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("EVP_EncryptFinal_ex failed");
    }

    EVP_CIPHER_CTX_free(ctx);
}

// ---------- CTR-DRBG AES-256 (SP 800-90A style) ----------

class CtrDrbgAes256 {
public:
    static constexpr std::size_t KEY_LEN = 32;
    static constexpr std::size_t V_LEN = 16;
    static constexpr std::size_t SEEDLEN = KEY_LEN + V_LEN;

    explicit CtrDrbgAes256(const std::array<std::uint8_t, SEEDLEN> &seed_material) {
        key_.fill(0);
        V_.fill(0);
        update(seed_material.data());
        reseed_counter_ = 1;
    }

    void generate(std::uint8_t *out, std::size_t nbytes) {
        std::vector<std::uint8_t> temp;
        temp.reserve(nbytes + 16);

        std::array<std::uint8_t, V_LEN> V_local = V_;
        while (temp.size() < nbytes) {
            inc_V(V_local);
            std::uint8_t block[16];
            aes256_ecb_encrypt_block(key_.data(), V_local.data(), block);
            temp.insert(temp.end(), block, block + 16);
        }

        std::memcpy(out, temp.data(), nbytes);
        V_ = V_local;

        update(nullptr);
        ++reseed_counter_;
    }

private:
    std::array<std::uint8_t, KEY_LEN> key_{};
    std::array<std::uint8_t, V_LEN> V_{};
    std::uint64_t reseed_counter_{0};

    static void inc_V(std::array<std::uint8_t, V_LEN> &V) {
        for (int i = static_cast<int>(V_LEN) - 1; i >= 0; --i) {
            std::uint16_t v = static_cast<std::uint16_t>(V[i]) + 1u;
            V[i] = static_cast<std::uint8_t>(v & 0xFFu);
            if ((v & 0x100u) == 0u) {
                break;
            }
        }
    }

    void update(const std::uint8_t *provided_data) {
        std::vector<std::uint8_t> temp(SEEDLEN);
        std::array<std::uint8_t, V_LEN> V_local = V_;

        std::size_t generated = 0;
        while (generated < SEEDLEN) {
            inc_V(V_local);
            std::uint8_t block[16];
            aes256_ecb_encrypt_block(key_.data(), V_local.data(), block);
            std::size_t to_copy =
                std::min<std::size_t>(SEEDLEN - generated, sizeof(block));
            std::memcpy(temp.data() + generated, block, to_copy);
            generated += to_copy;
        }

        if (provided_data != nullptr) {
            for (std::size_t i = 0; i < SEEDLEN; ++i) {
                temp[i] ^= provided_data[i];
            }
        }

        std::memcpy(key_.data(), temp.data(), KEY_LEN);
        std::memcpy(V_.data(), temp.data() + KEY_LEN, V_LEN);
    }
};

inline CtrDrbgAes256 instantiate_drbg_from_seed32(
    const std::array<std::uint8_t, 32> &seed32,
    const std::string &label) {
    std::vector<std::uint8_t> seed_material_vec =
        kdf_blake2b(label,
                    seed32.data(), seed32.size(),
                    CtrDrbgAes256::SEEDLEN);
    std::array<std::uint8_t, CtrDrbgAes256::SEEDLEN> seed_material{};
    std::memcpy(seed_material.data(), seed_material_vec.data(),
                CtrDrbgAes256::SEEDLEN);
    return CtrDrbgAes256(seed_material);
}

// ---------- Discrete Gaussian (table pré-computada) ----------
// sigma = 1.4, suporte [-8..8], tabela aproximada 16-bit CDF.

struct GaussTable {
    static constexpr int size = 17;
};

static const std::int16_t GAUSS_KS[GaussTable::size] = {
    -8, -7, -6, -5, -4, -3, -2, -1, 0,
     1,  2,  3,  4,  5,  6,  7,  8
};

static const std::uint32_t GAUSS_CDF[GaussTable::size] = {
         0u,     0u,     2u,    34u,   349u,
      2229u,  8960u, 23430u, 42106u, 56576u,
     63307u, 65187u, 65502u, 65534u, 65536u,
     65536u, 65536u
};

inline std::vector<std::int16_t> sample_noise_vector(int n, CtrDrbgAes256 &drbg) {
    std::vector<std::int16_t> out(static_cast<std::size_t>(n));
    for (int i = 0; i < n; ++i) {
        std::uint8_t buf[2];
        drbg.generate(buf, 2);
        std::uint16_t u = static_cast<std::uint16_t>(buf[0]) |
                           (static_cast<std::uint16_t>(buf[1]) << 8);

        for (int j = 0; j < GaussTable::size; ++j) {
            if (u < GAUSS_CDF[j]) {
                out[static_cast<std::size_t>(i)] = GAUSS_KS[j];
                break;
            }
        }
    }
    return out;
}

// ---------- mod q helpers ----------

inline std::vector<std::uint16_t> mod_q_vec(const std::vector<mpz_class> &v, int q) {
    std::vector<std::uint16_t> out(v.size());
    mpz_class q_mpz(q);
    for (std::size_t i = 0; i < v.size(); ++i) {
        mpz_class r = v[i] % q_mpz;
        if (r < 0) {
            r += q_mpz;
        }
        out[i] = static_cast<std::uint16_t>(r.get_si());
    }
    return out;
}

inline std::vector<std::uint16_t> mod_q_vec(const std::vector<std::int16_t> &v, int q) {
    std::vector<std::uint16_t> out(v.size());
    for (std::size_t i = 0; i < v.size(); ++i) {
        int x = static_cast<int>(v[i]) % q;
        if (x < 0) x += q;
        out[i] = static_cast<std::uint16_t>(x);
    }
    return out;
}

// ---------- Expand matrix A (n x n) from DRBG ----------

inline std::vector<std::uint16_t> expand_matrix_A(CtrDrbgAes256 &drbg) {
    const int n = KyFrogParams::n;
    const int q = KyFrogParams::q;
    const std::size_t bytes_needed = static_cast<std::size_t>(n) * n * 2;

    std::vector<std::uint8_t> rnd(bytes_needed);
    drbg.generate(rnd.data(), rnd.size());

    std::vector<std::uint16_t> A(static_cast<std::size_t>(n) * n);
    for (std::size_t i = 0; i < A.size(); ++i) {
        std::uint16_t v = static_cast<std::uint16_t>(rnd[2 * i]) |
                          (static_cast<std::uint16_t>(rnd[2 * i + 1]) << 8);
        A[i] = static_cast<std::uint16_t>(v % q);
    }
    return A;
}

// ---------- Packing/unpacking bits_per_coeff bits/coef ----------

inline std::vector<std::uint8_t> pack_poly(const std::vector<std::uint16_t> &poly) {
    const int n = KyFrogParams::n;
    const int bpc = KyFrogParams::bits_per_coeff();
    if (static_cast<int>(poly.size()) != n) {
        throw std::runtime_error("pack_poly: wrong length");
    }

    std::vector<std::uint8_t> out(
        static_cast<std::size_t>(KyFrogParams::poly_bytes_packed()), 0);
    std::uint32_t acc = 0;
    int acc_bits = 0;
    std::size_t idx = 0;

    for (int i = 0; i < n; ++i) {
        std::uint32_t x = poly[static_cast<std::size_t>(i)];
        if (x >= (1u << bpc)) {
            throw std::runtime_error("pack_poly: coefficient out of range");
        }
        acc |= x << acc_bits;
        acc_bits += bpc;
        while (acc_bits >= 8) {
            if (idx >= out.size()) {
                throw std::runtime_error("pack_poly: buffer overflow");
            }
            out[idx++] = static_cast<std::uint8_t>(acc & 0xFFu);
            acc >>= 8;
            acc_bits -= 8;
        }
    }

    if (acc_bits > 0) {
        if (idx >= out.size()) {
            throw std::runtime_error("pack_poly: final buffer overflow");
        }
        out[idx++] = static_cast<std::uint8_t>(acc & 0xFFu);
    }

    return out;
}

inline std::vector<std::uint16_t> unpack_poly(const std::vector<std::uint8_t> &data) {
    const int n = KyFrogParams::n;
    const int bpc = KyFrogParams::bits_per_coeff();
    const std::size_t expected_len =
        static_cast<std::size_t>(KyFrogParams::poly_bytes_packed());

    if (data.size() != expected_len) {
        throw std::runtime_error("unpack_poly: wrong data length");
    }

    std::vector<std::uint16_t> out(static_cast<std::size_t>(n));
    std::uint32_t acc = 0;
    int acc_bits = 0;
    std::size_t idx = 0;

    for (std::size_t i = 0; i < data.size(); ++i) {
        acc |= static_cast<std::uint32_t>(data[i]) << acc_bits;
        acc_bits += 8;
        while (acc_bits >= bpc && idx < static_cast<std::size_t>(n)) {
            out[idx++] = static_cast<std::uint16_t>(
                acc & ((1u << bpc) - 1u));
            acc >>= bpc;
            acc_bits -= bpc;
        }
    }

    if (idx != static_cast<std::size_t>(n)) {
        throw std::runtime_error("unpack_poly: wrong number of coefficients");
    }

    return out;
}

// ================== Helpers for KEM PKE per-bit ==================

struct CtBit {
    std::vector<std::uint16_t> u; // length n
    std::uint16_t v;
};

// Compute A^T * r (mod q), where A is n x n stored row-major.
inline std::vector<std::uint16_t> mat_transpose_vec_mul(
    const std::vector<std::uint16_t> &A,
    const std::vector<std::uint16_t> &r,
    int n,
    int q) {
    std::vector<std::uint16_t> out(static_cast<std::size_t>(n));
    for (int col = 0; col < n; ++col) {
        long long acc = 0;
        for (int row = 0; row < n; ++row) {
            std::size_t idx = static_cast<std::size_t>(row) * n +
                              static_cast<std::size_t>(col);
            acc += static_cast<long long>(A[idx]) *
                   static_cast<long long>(r[static_cast<std::size_t>(row)]);
        }
        long long x = acc % q;
        if (x < 0) x += q;
        out[static_cast<std::size_t>(col)] =
            static_cast<std::uint16_t>(x);
    }
    return out;
}

// Dot product <x, y> mod q, x,y length n.
inline std::uint16_t dot_mod_q(const std::vector<std::uint16_t> &x,
                               const std::vector<std::uint16_t> &y,
                               int n,
                               int q) {
    long long acc = 0;
    for (int i = 0; i < n; ++i) {
        acc += static_cast<long long>(x[static_cast<std::size_t>(i)]) *
               static_cast<long long>(y[static_cast<std::size_t>(i)]);
    }
    long long r = acc % q;
    if (r < 0) r += q;
    return static_cast<std::uint16_t>(r);
}

// PKE encrypt a single bit m_bit in {0,1}, given A, pk.t and drbg for noise.
inline CtBit pke_encrypt_bit(const std::vector<std::uint16_t> &A,
                             const std::vector<std::uint16_t> &t,
                             int m_bit,
                             CtrDrbgAes256 &drbg_noise) {
    const int n = KyFrogParams::n;
    const int q = KyFrogParams::q;

    // r, e1, e2 from discrete Gaussian
    std::vector<std::int16_t> r_noise = sample_noise_vector(n, drbg_noise);
    std::vector<std::int16_t> e1_noise = sample_noise_vector(n, drbg_noise);
    std::vector<std::int16_t> e2_noise = sample_noise_vector(1, drbg_noise);

    std::vector<std::uint16_t> r = mod_q_vec(r_noise, q);
    std::vector<std::uint16_t> e1 = mod_q_vec(e1_noise, q);
    std::uint16_t e2 = mod_q_vec(e2_noise, q)[0];

    // u = A^T * r + e1 (mod q)
    CtBit ct;
    ct.u = mat_transpose_vec_mul(A, r, n, q);
    for (int i = 0; i < n; ++i) {
        std::uint32_t tmp =
            static_cast<std::uint32_t>(ct.u[static_cast<std::size_t>(i)]) +
            static_cast<std::uint32_t>(e1[static_cast<std::size_t>(i)]);
        tmp %= static_cast<std::uint32_t>(q);
        ct.u[static_cast<std::size_t>(i)] = static_cast<std::uint16_t>(tmp);
    }

    // v = t^T r + e2 + m_bit * floor(q/2)
    std::uint16_t tr = dot_mod_q(t, r, n, q);
    std::uint32_t v_val =
        static_cast<std::uint32_t>(tr) +
        static_cast<std::uint32_t>(e2);
    if (m_bit == 1) {
        std::uint32_t half_q = static_cast<std::uint32_t>(q / 2);
        v_val += half_q;
    }
    v_val %= static_cast<std::uint32_t>(q);
    ct.v = static_cast<std::uint16_t>(v_val);

    return ct;
}

// PKE decrypt single bit using sk.s and A.
inline int pke_decrypt_bit(const CtBit &ct,
                           const std::vector<std::uint16_t> &s,
                           const std::vector<std::uint16_t> &A) {
    const int n = KyFrogParams::n;
    const int q = KyFrogParams::q;

    long long acc = 0;
    for (int i = 0; i < n; ++i) {
        acc += static_cast<long long>(ct.u[static_cast<std::size_t>(i)]) *
               static_cast<long long>(s[static_cast<std::size_t>(i)]);
    }
    long long us_mod = acc % q;
    if (us_mod < 0) us_mod += q;

    long long mu = static_cast<long long>(ct.v) - us_mod;
    mu %= q;
    if (mu < 0) mu += q;

    long long half_q = q / 2;
    long long dist0 = std::min(mu, static_cast<long long>(q) - mu);
    long long shifted = (mu + q - half_q) % q;
    long long dist1 = std::min(shifted, static_cast<long long>(q) - shifted);

    return (dist1 < dist0) ? 1 : 0;
}

// Encoding / decoding KEM ciphertext binary format.
inline std::vector<std::uint8_t> encode_kem_ciphertext(
    const std::vector<CtBit> &bits) {
    const int n = KyFrogParams::n;
    std::uint32_t nbits = static_cast<std::uint32_t>(bits.size());

    const std::size_t per_bit =
        static_cast<std::size_t>(n) * 2u + 2u;
    std::size_t total =
        4u + 1u + 4u + static_cast<std::size_t>(nbits) * per_bit;

    std::vector<std::uint8_t> out(total);
    std::size_t idx = 0;

    out[idx++] = 'K';
    out[idx++] = 'F';
    out[idx++] = 'K';
    out[idx++] = 'C';
    out[idx++] = 0x01; // version

    out[idx++] = static_cast<std::uint8_t>(nbits & 0xFFu);
    out[idx++] = static_cast<std::uint8_t>((nbits >> 8) & 0xFFu);
    out[idx++] = static_cast<std::uint8_t>((nbits >> 16) & 0xFFu);
    out[idx++] = static_cast<std::uint8_t>((nbits >> 24) & 0xFFu);

    for (const CtBit &cb : bits) {
        if (static_cast<int>(cb.u.size()) != n) {
            throw std::runtime_error("encode_kem_ciphertext: wrong u size");
        }
        for (int i = 0; i < n; ++i) {
            std::uint16_t v = cb.u[static_cast<std::size_t>(i)];
            out[idx++] = static_cast<std::uint8_t>(v & 0xFFu);
            out[idx++] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
        }
        std::uint16_t vv = cb.v;
        out[idx++] = static_cast<std::uint8_t>(vv & 0xFFu);
        out[idx++] = static_cast<std::uint8_t>((vv >> 8) & 0xFFu);
    }

    return out;
}

inline bool decode_kem_ciphertext(const std::vector<std::uint8_t> &data,
                                  std::vector<CtBit> &bits_out) {
    const int n = KyFrogParams::n;

    if (data.size() < 4u + 1u + 4u) {
        return false;
    }
    if (!(data[0] == 'K' && data[1] == 'F' && data[2] == 'K' && data[3] == 'C')) {
        return false;
    }
    if (data[4] != 0x01) {
        return false;
    }
    std::uint32_t nbits = static_cast<std::uint32_t>(data[5]) |
                           (static_cast<std::uint32_t>(data[6]) << 8) |
                           (static_cast<std::uint32_t>(data[7]) << 16) |
                           (static_cast<std::uint32_t>(data[8]) << 24);

    const std::size_t per_bit =
        static_cast<std::size_t>(n) * 2u + 2u;
    const std::size_t expected =
        4u + 1u + 4u + static_cast<std::size_t>(nbits) * per_bit;
    if (data.size() != expected) {
        return false;
    }

    bits_out.clear();
    bits_out.resize(static_cast<std::size_t>(nbits));

    std::size_t idx = 4u + 1u + 4u;
    for (std::size_t b = 0; b < bits_out.size(); ++b) {
        CtBit &cb = bits_out[b];
        cb.u.resize(static_cast<std::size_t>(n));
        for (int i = 0; i < n; ++i) {
            std::uint16_t v = static_cast<std::uint16_t>(data[idx]) |
                              (static_cast<std::uint16_t>(data[idx + 1]) << 8);
            idx += 2;
            cb.u[static_cast<std::size_t>(i)] = v;
        }
        std::uint16_t vv = static_cast<std::uint16_t>(data[idx]) |
                           (static_cast<std::uint16_t>(data[idx + 1]) << 8);
        idx += 2;
        cb.v = vv;
    }

    return true;
}

} // namespace detail

// ====================== Public API implementation ======================

void kyfrog_keygen_with_seed(const std::array<std::uint8_t, 48> &seed_material,
                             PublicKey &pk,
                             SecretKey &sk,
                             KeygenMeta &meta) {
    const int n = KyFrogParams::n;
    const int q = KyFrogParams::q;

    detail::CtrDrbgAes256 drbg_root(seed_material);

    std::array<std::uint8_t, 32> master_seed{};
    drbg_root.generate(master_seed.data(), master_seed.size());

    meta.seed_material = seed_material;
    meta.master_seed = master_seed;

    auto seedA_vec =
        detail::kdf_blake2b("KyFrog-seedA",
                            master_seed.data(), master_seed.size(), 32);
    auto seed_s_vec =
        detail::kdf_blake2b("KyFrog-seed-s",
                            master_seed.data(), master_seed.size(), 32);
    auto seed_e_vec =
        detail::kdf_blake2b("KyFrog-seed-e",
                            master_seed.data(), master_seed.size(), 32);

    for (std::size_t i = 0; i < 32; ++i) {
        meta.seedA[i] = seedA_vec[i];
        meta.seed_s[i] = seed_s_vec[i];
        meta.seed_e[i] = seed_e_vec[i];
    }

    std::array<std::uint8_t, 32> seedA{};
    std::array<std::uint8_t, 32> seed_s{};
    std::array<std::uint8_t, 32> seed_e{};
    std::memcpy(seedA.data(), seedA_vec.data(), 32);
    std::memcpy(seed_s.data(), seed_s_vec.data(), 32);
    std::memcpy(seed_e.data(), seed_e_vec.data(), 32);

    detail::CtrDrbgAes256 drbg_A =
        detail::instantiate_drbg_from_seed32(seedA, "KyFrog-DRBG-A");
    detail::CtrDrbgAes256 drbg_s =
        detail::instantiate_drbg_from_seed32(seed_s, "KyFrog-DRBG-s");
    detail::CtrDrbgAes256 drbg_e =
        detail::instantiate_drbg_from_seed32(seed_e, "KyFrog-DRBG-e");

    std::vector<std::uint16_t> A = detail::expand_matrix_A(drbg_A);

    std::vector<std::int16_t> s_noise = detail::sample_noise_vector(n, drbg_s);
    std::vector<std::int16_t> e_noise = detail::sample_noise_vector(n, drbg_e);

    std::vector<std::uint16_t> s_vec = detail::mod_q_vec(s_noise, q);
    std::vector<std::uint16_t> e_vec = detail::mod_q_vec(e_noise, q);

    std::vector<mpz_class> As(static_cast<std::size_t>(n));
    for (int row = 0; row < n; ++row) {
        mpz_class acc(0);
        const std::size_t base = static_cast<std::size_t>(row) * n;
        for (int col = 0; col < n; ++col) {
            std::uint16_t a = A[base + static_cast<std::size_t>(col)];
            std::uint16_t s = s_vec[static_cast<std::size_t>(col)];
            acc += mpz_class(a) * mpz_class(s);
        }
        As[static_cast<std::size_t>(row)] = acc;
    }

    std::vector<std::uint16_t> t_vec = detail::mod_q_vec(As, q);
    for (int i = 0; i < n; ++i) {
        std::uint32_t tmp =
            static_cast<std::uint32_t>(t_vec[static_cast<std::size_t>(i)]) +
            static_cast<std::uint32_t>(e_vec[static_cast<std::size_t>(i)]);
        tmp %= static_cast<std::uint32_t>(q);
        t_vec[static_cast<std::size_t>(i)] = static_cast<std::uint16_t>(tmp);
    }

    pk.seedA = meta.seedA;
    pk.t = std::move(t_vec);
    sk.s = std::move(s_vec);
}

void kyfrog_keygen_random(PublicKey &pk,
                          SecretKey &sk,
                          KeygenMeta &meta) {
    std::array<std::uint8_t, 48> seed_material{};
    randombytes_buf(seed_material.data(), seed_material.size());
    kyfrog_keygen_with_seed(seed_material, pk, sk, meta);
}

std::vector<std::uint8_t> serialize_public_key(const PublicKey &pk, bool packed) {
    if (pk.seedA.size() != 32) {
        throw std::runtime_error("serialize_public_key: seedA must be 32 bytes");
    }
    if (static_cast<int>(pk.t.size()) != KyFrogParams::n) {
        throw std::runtime_error("serialize_public_key: wrong t length");
    }

    std::vector<std::uint8_t> out;
    out.reserve(32 +
                static_cast<std::size_t>(KyFrogParams::poly_bytes_packed()));
    out.insert(out.end(), pk.seedA.begin(), pk.seedA.end());

    if (packed) {
        std::vector<std::uint8_t> packed_t = detail::pack_poly(pk.t);
        out.insert(out.end(), packed_t.begin(), packed_t.end());
    } else {
        for (std::uint16_t v : pk.t) {
            out.push_back(static_cast<std::uint8_t>(v & 0xFFu));
            out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFFu));
        }
    }

    return out;
}

std::vector<std::uint8_t> serialize_secret_key(const SecretKey &sk) {
    if (static_cast<int>(sk.s.size()) != KyFrogParams::n) {
        throw std::runtime_error("serialize_secret_key: wrong s length");
    }
    std::vector<std::uint8_t> out;
    out.reserve(static_cast<std::size_t>(KyFrogParams::poly_bytes_u16()));
    for (std::uint16_t v : sk.s) {
        out.push_back(static_cast<std::uint8_t>(v & 0xFFu));
        out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFFu));
    }
    return out;
}

PublicKey deserialize_public_key(const std::vector<std::uint8_t> &data,
                                 bool packed) {
    if (data.size() < 32u) {
        throw std::runtime_error("deserialize_public_key: data too short");
    }

    PublicKey pk;
    std::memcpy(pk.seedA.data(), data.data(), 32);

    const std::size_t rest_len = data.size() - 32u;
    if (packed) {
        if (rest_len != static_cast<std::size_t>(KyFrogParams::poly_bytes_packed())) {
            throw std::runtime_error("deserialize_public_key: wrong packed t size");
        }
        std::vector<std::uint8_t> packed_t(rest_len);
        std::memcpy(packed_t.data(), data.data() + 32, rest_len);
        pk.t = detail::unpack_poly(packed_t);
    } else {
        if (rest_len != static_cast<std::size_t>(KyFrogParams::poly_bytes_u16())) {
            throw std::runtime_error("deserialize_public_key: wrong raw t size");
        }
        pk.t.resize(static_cast<std::size_t>(KyFrogParams::n));
        for (int i = 0; i < KyFrogParams::n; ++i) {
            std::size_t idx = 32u + static_cast<std::size_t>(i) * 2u;
            std::uint16_t v = static_cast<std::uint16_t>(data[idx]) |
                              (static_cast<std::uint16_t>(data[idx + 1]) << 8);
            pk.t[static_cast<std::size_t>(i)] = v;
        }
    }

    return pk;
}

SecretKey deserialize_secret_key(const std::vector<std::uint8_t> &data) {
    const std::size_t expected =
        static_cast<std::size_t>(KyFrogParams::poly_bytes_u16());
    if (data.size() != expected) {
        throw std::runtime_error("deserialize_secret_key: wrong size");
    }

    SecretKey sk;
    sk.s.resize(static_cast<std::size_t>(KyFrogParams::n));
    for (int i = 0; i < KyFrogParams::n; ++i) {
        std::size_t idx = static_cast<std::size_t>(i) * 2u;
        std::uint16_t v = static_cast<std::uint16_t>(data[idx]) |
                          (static_cast<std::uint16_t>(data[idx + 1]) << 8);
        sk.s[static_cast<std::size_t>(i)] = v;
    }
    return sk;
}

bool validate_keypair(const PublicKey &pk,
                      const SecretKey &sk,
                      std::string &reason) {
    const int n = KyFrogParams::n;
    const int q = KyFrogParams::q;

    if (static_cast<int>(pk.t.size()) != n) {
        reason = "public key t length != n";
        return false;
    }
    if (static_cast<int>(sk.s.size()) != n) {
        reason = "secret key s length != n";
        return false;
    }

    for (int i = 0; i < n; ++i) {
        if (pk.t[static_cast<std::size_t>(i)] >= static_cast<std::uint16_t>(q)) {
            reason = "public key coefficient out of range";
            return false;
        }
        if (sk.s[static_cast<std::size_t>(i)] >= static_cast<std::uint16_t>(q)) {
            reason = "secret key coefficient out of range";
            return false;
        }
    }

    std::array<std::uint8_t, 32> seedA = pk.seedA;
    detail::CtrDrbgAes256 drbg_A =
        detail::instantiate_drbg_from_seed32(seedA, "KyFrog-DRBG-A");
    std::vector<std::uint16_t> A = detail::expand_matrix_A(drbg_A);

    std::vector<mpz_class> As(static_cast<std::size_t>(n));
    for (int row = 0; row < n; ++row) {
        mpz_class acc(0);
        const std::size_t base = static_cast<std::size_t>(row) * n;
        for (int col = 0; col < n; ++col) {
            std::uint16_t a = A[base + static_cast<std::size_t>(col)];
            std::uint16_t s_val = sk.s[static_cast<std::size_t>(col)];
            acc += mpz_class(a) * mpz_class(s_val);
        }
        As[static_cast<std::size_t>(row)] = acc;
    }

    std::vector<std::uint16_t> t_calc = detail::mod_q_vec(As, q);

    const int max_noise = 24; // generous bound for sigma=1.4 truncated
    for (int i = 0; i < n; ++i) {
        int diff = static_cast<int>(pk.t[static_cast<std::size_t>(i)]) -
                   static_cast<int>(t_calc[static_cast<std::size_t>(i)]);
        diff %= q;
        if (diff < 0) diff += q;
        if (diff > q / 2) diff -= q;
        if (std::abs(diff) > max_noise) {
            reason = "A*s and t differ by too much noise";
            return false;
        }
    }

    reason = "OK";
    return true;
}

std::array<std::uint8_t, 32> derive_file_key(const PublicKey &pk,
                                             const SecretKey &sk) {
    std::vector<std::uint8_t> pk_bytes = serialize_public_key(pk, true);
    std::vector<std::uint8_t> sk_bytes = serialize_secret_key(sk);

    std::vector<std::uint8_t> concat;
    concat.reserve(pk_bytes.size() + sk_bytes.size());
    concat.insert(concat.end(), pk_bytes.begin(), pk_bytes.end());
    concat.insert(concat.end(), sk_bytes.begin(), sk_bytes.end());

    auto key_vec =
        detail::kdf_blake2b("KyFrog-FileKey",
                            concat.data(), concat.size(), 32);

    std::array<std::uint8_t, 32> out{};
    std::memcpy(out.data(), key_vec.data(), 32);
    return out;
}

// ========================= KEM implementation =========================

bool kem_encapsulate(const PublicKey &pk,
                     std::vector<std::uint8_t> &ciphertext,
                     std::array<std::uint8_t, 32> &shared_key) {
    const std::size_t nbits = 256;

    // 1) Pick random m (256-bit) via libsodium
    std::array<std::uint8_t, 32> m{};
    randombytes_buf(m.data(), m.size());

    // 2) Serialize pk
    std::vector<std::uint8_t> pk_bytes = serialize_public_key(pk, true);

    // 3) coins = BLAKE2b("KyFrog-KEM-coins", pk_bytes || m)
    std::vector<std::uint8_t> buf;
    buf.reserve(pk_bytes.size() + m.size());
    buf.insert(buf.end(), pk_bytes.begin(), pk_bytes.end());
    buf.insert(buf.end(), m.begin(), m.end());

    auto coins =
        detail::kdf_blake2b("KyFrog-KEM-coins",
                            buf.data(), buf.size(), 32);

    // 4) noise seed_material for DRBG
    auto noise_seed_vec =
        detail::kdf_blake2b("KyFrog-KEM-noise",
                            coins.data(), coins.size(),
                            detail::CtrDrbgAes256::SEEDLEN);
    std::array<std::uint8_t, detail::CtrDrbgAes256::SEEDLEN> noise_seed{};
    std::memcpy(noise_seed.data(), noise_seed_vec.data(),
                detail::CtrDrbgAes256::SEEDLEN);
    detail::CtrDrbgAes256 drbg_noise(noise_seed);

    // 5) Expand A from pk.seedA
    std::array<std::uint8_t, 32> seedA = pk.seedA;
    detail::CtrDrbgAes256 drbg_A =
        detail::instantiate_drbg_from_seed32(seedA, "KyFrog-DRBG-A");
    std::vector<std::uint16_t> A = detail::expand_matrix_A(drbg_A);

    // 6) Encrypt each bit of m
    std::vector<detail::CtBit> bits;
    bits.reserve(nbits);

    for (std::size_t i = 0; i < nbits; ++i) {
        std::size_t byte_idx = i / 8;
        std::size_t bit_idx  = i % 8;
        int bit_val = (m[byte_idx] >> bit_idx) & 0x01;
        detail::CtBit ct_bit =
            detail::pke_encrypt_bit(A, pk.t, bit_val, drbg_noise);
        bits.push_back(std::move(ct_bit));
    }

    // 7) Encode ciphertext
    ciphertext = detail::encode_kem_ciphertext(bits);

    // 8) H(ct)
    auto Hc = detail::hash32_blake2b("KyFrog-KEM-ct-hash",
                                     ciphertext.data(), ciphertext.size());

    // 9) shared_key = BLAKE2b("KyFrog-KEM-SS", m || Hc)
    std::vector<std::uint8_t> km;
    km.reserve(m.size() + Hc.size());
    km.insert(km.end(), m.begin(), m.end());
    km.insert(km.end(), Hc.begin(), Hc.end());

    auto ss =
        detail::kdf_blake2b("KyFrog-KEM-SS",
                            km.data(), km.size(), 32);
    std::memcpy(shared_key.data(), ss.data(), 32);

    return true;
}

bool kem_decapsulate(const PublicKey &pk,
                     const SecretKey &sk,
                     const std::vector<std::uint8_t> &ciphertext,
                     std::array<std::uint8_t, 32> &shared_key,
                     bool &valid) {
    const std::size_t nbits = 256;

    // H(ct) precomputed
    auto Hc = detail::hash32_blake2b("KyFrog-KEM-ct-hash",
                                     ciphertext.data(), ciphertext.size());

    // Fallback secret z = BLAKE2b("KyFrog-KEM-fallback", serialize(sk))
    std::vector<std::uint8_t> sk_bytes = serialize_secret_key(sk);
    auto z = detail::kdf_blake2b("KyFrog-KEM-fallback",
                                 sk_bytes.data(), sk_bytes.size(), 32);

    auto derive_fail_key = [&](void) {
        std::vector<std::uint8_t> tmp;
        tmp.reserve(z.size() + Hc.size());
        tmp.insert(tmp.end(), z.begin(), z.end());
        tmp.insert(tmp.end(), Hc.begin(), Hc.end());
        auto ss_fail =
            detail::kdf_blake2b("KyFrog-KEM-SS-fail",
                                tmp.data(), tmp.size(), 32);
        std::memcpy(shared_key.data(), ss_fail.data(), 32);
    };

    // Parse ciphertext
    std::vector<detail::CtBit> bits;
    if (!detail::decode_kem_ciphertext(ciphertext, bits)) {
        valid = false;
        derive_fail_key();
        return false;
    }
    if (bits.size() != nbits) {
        valid = false;
        derive_fail_key();
        return false;
    }

    // Expand A from pk.seedA
    std::array<std::uint8_t, 32> seedA = pk.seedA;
    detail::CtrDrbgAes256 drbg_A =
        detail::instantiate_drbg_from_seed32(seedA, "KyFrog-DRBG-A");
    std::vector<std::uint16_t> A = detail::expand_matrix_A(drbg_A);

    // Decrypt bits → m'
    std::array<std::uint8_t, 32> m_prime{};
    for (std::size_t i = 0; i < nbits; ++i) {
        int bit_val = detail::pke_decrypt_bit(bits[i], sk.s, A);
        std::size_t byte_idx = i / 8;
        std::size_t bit_idx  = i % 8;
        if (bit_val) {
            m_prime[byte_idx] |= static_cast<std::uint8_t>(1u << bit_idx);
        }
    }

    // Recompute coins and re-encrypt deterministically
    std::vector<std::uint8_t> pk_bytes = serialize_public_key(pk, true);
    std::vector<std::uint8_t> buf;
    buf.reserve(pk_bytes.size() + m_prime.size());
    buf.insert(buf.end(), pk_bytes.begin(), pk_bytes.end());
    buf.insert(buf.end(), m_prime.begin(), m_prime.end());

    auto coins =
        detail::kdf_blake2b("KyFrog-KEM-coins",
                            buf.data(), buf.size(), 32);

    auto noise_seed_vec =
        detail::kdf_blake2b("KyFrog-KEM-noise",
                            coins.data(), coins.size(),
                            detail::CtrDrbgAes256::SEEDLEN);
    std::array<std::uint8_t, detail::CtrDrbgAes256::SEEDLEN> noise_seed{};
    std::memcpy(noise_seed.data(), noise_seed_vec.data(),
                detail::CtrDrbgAes256::SEEDLEN);
    detail::CtrDrbgAes256 drbg_noise(noise_seed);

    std::vector<detail::CtBit> bits_reenc;
    bits_reenc.reserve(nbits);
    for (std::size_t i = 0; i < nbits; ++i) {
        std::size_t byte_idx = i / 8;
        std::size_t bit_idx  = i % 8;
        int bit_val = (m_prime[byte_idx] >> bit_idx) & 0x01;
        detail::CtBit ct_bit =
            detail::pke_encrypt_bit(A, pk.t, bit_val, drbg_noise);
        bits_reenc.push_back(std::move(ct_bit));
    }
    std::vector<std::uint8_t> ct_reenc =
        detail::encode_kem_ciphertext(bits_reenc);

    if (ct_reenc.size() != ciphertext.size() ||
        std::memcmp(ct_reenc.data(), ciphertext.data(), ciphertext.size()) != 0) {
        valid = false;
        derive_fail_key();
        return false;
    }

    // FO check passed: derive shared key
    std::vector<std::uint8_t> km;
    km.reserve(m_prime.size() + Hc.size());
    km.insert(km.end(), m_prime.begin(), m_prime.end());
    km.insert(km.end(), Hc.begin(), Hc.end());

    auto ss_ok =
        detail::kdf_blake2b("KyFrog-KEM-SS",
                            km.data(), km.size(), 32);
    std::memcpy(shared_key.data(), ss_ok.data(), 32);
    valid = true;
    return true;
}

} // namespace kyfrog
