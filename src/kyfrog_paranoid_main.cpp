
// kyfrog_paranoid_main.cpp (English CLI)
//
// C++23 CLI for KyFrog-1024-1103-Paranoid.
//
// Behavior:
//   - Always writes key files: public.pem and private.pem
//   - --validate-keys / --validade-keys look for public.pem and private.pem
//   - --crypt <file>   uses public.pem / private.pem from current directory
//   - --decrypt <file> idem
//   - Keys are stored as base64 PEM ("PGP style") with custom headers.
//
// Commands:
//   --generate-seed
//   --generate-keys [--seed HEX_96]
//   --validate-keys
//   --validade-keys   (Brazilian alias, same behavior)
//   --crypt   <file>
//   --decrypt <file>
//
// KEM FO-CCA is implemented in the core (kyfrog_paranoid_core.cpp) via
// kem_encapsulate / kem_decapsulate but is not exposed in this CLI to keep
// the interface small and file-oriented.
//
// Example build (clang++ + lld):
//   clang++ -std=c++23 -Ofast -march=native -mtune=native -flto \\
//     kyfrog_paranoid_core.cpp kyfrog_paranoid_main.cpp \\
//     -o kyfrog \\
//     -lsodium -lcrypto -lssl -lgmp -lgmpxx -fuse-ld=lld
//
// ---------------------------------------------------------------------

#include "kyfrog_paranoid.hpp"

#include <sodium.h>
#include <openssl/evp.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

using kyfrog::PublicKey;
using kyfrog::SecretKey;
using kyfrog::KeygenMeta;

// ===================== General utilities =====================

namespace {

// ---- file I/O ----

bool read_file(const std::string &path, std::vector<std::uint8_t> &out) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    f.seekg(0, std::ios::end);
    std::streampos sz = f.tellg();
    if (sz < 0) return false;
    f.seekg(0, std::ios::beg);
    out.resize(static_cast<std::size_t>(sz));
    if (sz > 0) {
        f.read(reinterpret_cast<char *>(out.data()), sz);
        if (!f) return false;
    }
    return true;
}

bool write_file(const std::string &path, const std::vector<std::uint8_t> &data) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    if (!data.empty()) {
        f.write(reinterpret_cast<const char *>(data.data()),
                static_cast<std::streamsize>(data.size()));
        if (!f) return false;
    }
    return true;
}

// ---- hex helpers ----

std::string to_hex(const std::uint8_t *data, std::size_t len) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (std::size_t i = 0; i < len; ++i) {
        oss << std::setw(2) << static_cast<int>(data[i]);
    }
    return oss.str();
}

int from_hex_char(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

bool hex_to_bytes(const std::string &hex, std::vector<std::uint8_t> &out) {
    if (hex.size() % 2 != 0) return false;
    std::size_t n = hex.size() / 2;
    out.resize(n);
    for (std::size_t i = 0; i < n; ++i) {
        int hi = from_hex_char(hex[2 * i]);
        int lo = from_hex_char(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
    }
    return true;
}

// ===================== PEM base64 via libsodium =====================

constexpr const char *PUB_HEADER  = "KYFROG PARANOID PUBLIC KEY";
constexpr const char *PRIV_HEADER = "KYFROG PARANOID PRIVATE KEY";

bool write_pem(const std::string &path,
               const char *header,
               const std::vector<std::uint8_t> &bin) {
    const int variant = sodium_base64_VARIANT_ORIGINAL;
    std::size_t b64_len_max = sodium_base64_ENCODED_LEN(bin.size(), variant);
    std::string b64(b64_len_max, '\0');

    sodium_bin2base64(b64.data(), b64.size(),
                      bin.data(), bin.size(),
                      variant);
    // adjust to real strlen
    b64.resize(std::strlen(b64.c_str()));

    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;

    out << "-----BEGIN " << header << "-----\n";
    const std::size_t line_len = 64;
    for (std::size_t i = 0; i < b64.size(); i += line_len) {
        out << b64.substr(i, line_len) << "\n";
    }
    out << "-----END " << header << "-----\n";
    return true;
}

bool read_pem(const std::string &path,
              const char *header,
              std::vector<std::uint8_t> &bin) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;

    std::string begin = std::string("-----BEGIN ") + header + "-----";
    std::string end   = std::string("-----END ")   + header + "-----";

    bool in_body = false;
    std::string b64;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (line == begin) {
            in_body = true;
            continue;
        }
        if (line == end) {
            break;
        }
        if (in_body) {
            b64 += line;
        }
    }
    if (!in_body || b64.empty()) return false;

    const int variant = sodium_base64_VARIANT_ORIGINAL;
    bin.resize(b64.size());
    std::size_t bin_len = 0;
    if (sodium_base642bin(bin.data(), bin.size(),
                          b64.data(), b64.size(),
                          nullptr, &bin_len, nullptr,
                          variant) != 0) {
        return false;
    }
    bin.resize(bin_len);
    return true;
}

// ===================== AES-256-GCM for files =====================

class EvpCipherCtx {
public:
    EvpCipherCtx() : ctx_(EVP_CIPHER_CTX_new()) {
        if (!ctx_) throw std::runtime_error("EVP_CIPHER_CTX_new failed");
    }
    ~EvpCipherCtx() {
        if (ctx_) EVP_CIPHER_CTX_free(ctx_);
    }
    EVP_CIPHER_CTX *get() { return ctx_; }
    operator EVP_CIPHER_CTX*() { return ctx_; }
    EvpCipherCtx(const EvpCipherCtx&) = delete;
    EvpCipherCtx& operator=(const EvpCipherCtx&) = delete;
private:
    EVP_CIPHER_CTX *ctx_;
};

bool aes256_gcm_encrypt(const std::array<std::uint8_t, 32> &key,
                        const std::vector<std::uint8_t> &plaintext,
                        std::vector<std::uint8_t> &file_data) {
    const char magic[4] = {'K','Y','F','G'};
    const std::uint8_t version = 0x01;
    const std::size_t nonce_len = 12;
    const std::size_t tag_len = 16;

    std::array<std::uint8_t, 12> nonce{};
    randombytes_buf(nonce.data(), nonce.size());

    std::vector<std::uint8_t> ciphertext(plaintext.size() + 16);
    int out_len1 = 0, out_len2 = 0;

    EvpCipherCtx ctx;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
        std::cerr << "EVP_EncryptInit_ex failed\n";
        return false;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                             static_cast<int>(nonce_len), nullptr) != 1) {
        std::cerr << "EVP_CTRL_GCM_SET_IVLEN failed\n";
        return false;
    }
    if (EVP_EncryptInit_ex(ctx, nullptr, nullptr,
                           key.data(), nonce.data()) != 1) {
        std::cerr << "EVP_EncryptInit_ex (key/iv) failed\n";
        return false;
    }

    if (!plaintext.empty()) {
        if (EVP_EncryptUpdate(ctx,
                              ciphertext.data(), &out_len1,
                              plaintext.data(),
                              static_cast<int>(plaintext.size())) != 1) {
            std::cerr << "EVP_EncryptUpdate failed\n";
            return false;
        }
    }

    if (EVP_EncryptFinal_ex(ctx,
                            ciphertext.data() + out_len1,
                            &out_len2) != 1) {
        std::cerr << "EVP_EncryptFinal_ex failed\n";
        return false;
    }
    ciphertext.resize(static_cast<std::size_t>(out_len1 + out_len2));

    std::array<unsigned char, 16> tag{};
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG,
                             static_cast<int>(tag_len),
                             tag.data()) != 1) {
        std::cerr << "EVP_CTRL_GCM_GET_TAG failed\n";
        return false;
    }

    file_data.clear();
    file_data.reserve(4 + 1 + nonce_len + ciphertext.size() + tag_len);
    file_data.insert(file_data.end(),
                     reinterpret_cast<const std::uint8_t*>(magic),
                     reinterpret_cast<const std::uint8_t*>(magic) + 4);
    file_data.push_back(version);
    file_data.insert(file_data.end(), nonce.begin(), nonce.end());
    file_data.insert(file_data.end(), ciphertext.begin(), ciphertext.end());
    file_data.insert(file_data.end(), tag.begin(), tag.end());

    return true;
}

bool aes256_gcm_decrypt(const std::array<std::uint8_t, 32> &key,
                        const std::vector<std::uint8_t> &file_data,
                        std::vector<std::uint8_t> &plaintext) {
    const std::size_t min_size = 4 + 1 + 12 + 16;
    if (file_data.size() < min_size) {
        std::cerr << "Ciphertext file too short\n";
        return false;
    }

    const char expected_magic[4] = {'K','Y','F','G'};
    if (std::memcmp(file_data.data(), expected_magic, 4) != 0) {
        std::cerr << "Invalid file magic\n";
        return false;
    }
    std::uint8_t version = file_data[4];
    if (version != 0x01) {
        std::cerr << "Unsupported file version\n";
        return false;
    }

    const std::size_t nonce_len = 12;
    const std::size_t tag_len = 16;

    std::array<std::uint8_t, 12> nonce{};
    std::memcpy(nonce.data(), file_data.data() + 5, nonce_len);

    const std::size_t header_len = 4 + 1 + nonce_len;
    if (file_data.size() < header_len + tag_len) {
        std::cerr << "Ciphertext file corrupted\n";
        return false;
    }

    const std::size_t tag_offset = file_data.size() - tag_len;
    const std::size_t ct_len = tag_offset - header_len;

    std::vector<std::uint8_t> ciphertext(ct_len);
    std::memcpy(ciphertext.data(),
                file_data.data() + header_len,
                ct_len);

    std::array<unsigned char, 16> tag{};
    std::memcpy(tag.data(),
                file_data.data() + tag_offset,
                tag_len);

    plaintext.resize(ct_len);
    int out_len1 = 0, out_len2 = 0;

    EvpCipherCtx ctx;
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
        std::cerr << "EVP_DecryptInit_ex failed\n";
        return false;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                             static_cast<int>(nonce_len), nullptr) != 1) {
        std::cerr << "EVP_CTRL_GCM_SET_IVLEN failed\n";
        return false;
    }
    if (EVP_DecryptInit_ex(ctx, nullptr, nullptr,
                           key.data(), nonce.data()) != 1) {
        std::cerr << "EVP_DecryptInit_ex (key/iv) failed\n";
        return false;
    }

    if (EVP_DecryptUpdate(ctx,
                          plaintext.data(), &out_len1,
                          ciphertext.data(),
                          static_cast<int>(ciphertext.size())) != 1) {
        std::cerr << "EVP_DecryptUpdate failed\n";
        return false;
    }

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG,
                             static_cast<int>(tag_len),
                             tag.data()) != 1) {
        std::cerr << "EVP_CTRL_GCM_SET_TAG failed\n";
        return false;
    }

    int ret = EVP_DecryptFinal_ex(ctx,
                                  plaintext.data() + out_len1,
                                  &out_len2);
    if (ret <= 0) {
        std::cerr << "EVP_DecryptFinal_ex failed (tag mismatch?)\n";
        return false;
    }

    plaintext.resize(static_cast<std::size_t>(out_len1 + out_len2));
    return true;
}

// ===================== CLI commands =====================

void print_usage(const char *prog) {
    std::cout
        << "KyFrog-1024-1103-Paranoid (C++23)\n\n"
        << "Usage:\n"
        << "  " << prog << " --generate-seed\n"
        << "  " << prog << " --generate-keys [--seed HEX_96]\n"
        << "  " << prog << " --validate-keys\n"
        << "  " << prog << " --validade-keys\n"
        << "  " << prog << " --crypt   <file>\n"
        << "  " << prog << " --decrypt <file>\n";
}

int cmd_generate_seed() {
    std::array<std::uint8_t, 48> seed{};
    randombytes_buf(seed.data(), seed.size());
    std::cout << to_hex(seed.data(), seed.size()) << "\n";
    return 0;
}

int cmd_generate_keys(const std::vector<std::uint8_t> *seed_opt) {
    PublicKey pk;
    SecretKey sk;
    KeygenMeta meta;

    std::array<std::uint8_t, 48> seed_material{};
    if (seed_opt) {
        if (seed_opt->size() != 48) {
            std::cerr << "Seed must be exactly 48 bytes (96 hex chars).\n";
            return 1;
        }
        std::memcpy(seed_material.data(), seed_opt->data(), 48);
    } else {
        randombytes_buf(seed_material.data(), seed_material.size());
    }

    try {
        kyfrog::kyfrog_keygen_with_seed(seed_material, pk, sk, meta);
    } catch (const std::exception &e) {
        std::cerr << "Keygen error: " << e.what() << "\n";
        return 1;
    }

    std::vector<std::uint8_t> pk_bin = kyfrog::serialize_public_key(pk, true);
    std::vector<std::uint8_t> sk_bin = kyfrog::serialize_secret_key(sk);

    if (!write_pem("public.pem",  PUB_HEADER, pk_bin)) {
        std::cerr << "Failed to write public.pem\n";
        return 1;
    }
    if (!write_pem("private.pem", PRIV_HEADER, sk_bin)) {
        std::cerr << "Failed to write private.pem\n";
        return 1;
    }

    std::cout << "KyFrog-1024-1103-Paranoid keypair generated.\n";
    std::cout << "  seed_material_hex = "
              << to_hex(seed_material.data(), seed_material.size()) << "\n";
    std::cout << "  public  key: public.pem\n";
    std::cout << "  private key: private.pem\n";
    return 0;
}

int cmd_validate_keys() {
    std::vector<std::uint8_t> pk_bin;
    std::vector<std::uint8_t> sk_bin;

    if (!read_pem("public.pem", PUB_HEADER, pk_bin)) {
        std::cerr << "Failed to read public.pem\n";
        return 1;
    }
    if (!read_pem("private.pem", PRIV_HEADER, sk_bin)) {
        std::cerr << "Failed to read private.pem\n";
        return 1;
    }

    try {
        PublicKey pk = kyfrog::deserialize_public_key(pk_bin, true);
        SecretKey sk = kyfrog::deserialize_secret_key(sk_bin);

        std::string reason;
        bool ok = kyfrog::validate_keypair(pk, sk, reason);
        if (ok) {
            std::cout << "[KyFrog] Keys are valid: " << reason << "\n";
            return 0;
        } else {
            std::cout << "[KyFrog] Keys are INVALID: " << reason << "\n";
            return 2;
        }
    } catch (const std::exception &e) {
        std::cerr << "Key validation error: " << e.what() << "\n";
        return 1;
    }
}

bool ends_with(const std::string &s, const std::string &suffix) {
    if (s.size() < suffix.size()) return false;
    return s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

int cmd_crypt(const std::string &in_path) {
    std::vector<std::uint8_t> pk_bin;
    std::vector<std::uint8_t> sk_bin;

    if (!read_pem("public.pem", PUB_HEADER, pk_bin)) {
        std::cerr << "Failed to read public.pem\n";
        return 1;
    }
    if (!read_pem("private.pem", PRIV_HEADER, sk_bin)) {
        std::cerr << "Failed to read private.pem\n";
        return 1;
    }

    PublicKey pk = kyfrog::deserialize_public_key(pk_bin, true);
    SecretKey sk = kyfrog::deserialize_secret_key(sk_bin);

    std::string reason;
    if (!kyfrog::validate_keypair(pk, sk, reason)) {
        std::cerr << "Keypair failed validation: " << reason << "\n";
        return 2;
    }

    std::array<std::uint8_t, 32> file_key = kyfrog::derive_file_key(pk, sk);

    std::vector<std::uint8_t> plaintext;
    if (!read_file(in_path, plaintext)) {
        std::cerr << "Failed to read input file: " << in_path << "\n";
        return 1;
    }

    std::vector<std::uint8_t> file_data;
    if (!aes256_gcm_encrypt(file_key, plaintext, file_data)) {
        std::cerr << "AES-256-GCM encryption failed\n";
        return 1;
    }

    std::string out_path = in_path + ".kfenc";
    if (!write_file(out_path, file_data)) {
        std::cerr << "Failed to write encrypted file: " << out_path << "\n";
        return 1;
    }

    std::cout << "[KyFrog] Encrypted to: " << out_path << "\n";
    return 0;
}

int cmd_decrypt(const std::string &in_path) {
    std::vector<std::uint8_t> pk_bin;
    std::vector<std::uint8_t> sk_bin;

    if (!read_pem("public.pem", PUB_HEADER, pk_bin)) {
        std::cerr << "Failed to read public.pem\n";
        return 1;
    }
    if (!read_pem("private.pem", PRIV_HEADER, sk_bin)) {
        std::cerr << "Failed to read private.pem\n";
        return 1;
    }

    PublicKey pk = kyfrog::deserialize_public_key(pk_bin, true);
    SecretKey sk = kyfrog::deserialize_secret_key(sk_bin);

    std::string reason;
    if (!kyfrog::validate_keypair(pk, sk, reason)) {
        std::cerr << "Keypair failed validation: " << reason << "\n";
        return 2;
    }

    std::array<std::uint8_t, 32> file_key = kyfrog::derive_file_key(pk, sk);

    std::vector<std::uint8_t> file_data;
    if (!read_file(in_path, file_data)) {
        std::cerr << "Failed to read encrypted file: " << in_path << "\n";
        return 1;
    }

    std::vector<std::uint8_t> plaintext;
    if (!aes256_gcm_decrypt(file_key, file_data, plaintext)) {
        std::cerr << "AES-256-GCM decryption failed (tag mismatch?)\n";
        return 1;
    }

    std::string out_path;
    if (ends_with(in_path, ".kfenc")) {
        out_path = in_path.substr(0, in_path.size() - 6);
    } else {
        out_path = in_path + ".dec";
    }

    if (!write_file(out_path, plaintext)) {
        std::cerr << "Failed to write decrypted file: " << out_path << "\n";
        return 1;
    }

    std::cout << "[KyFrog] Decrypted to: " << out_path << "\n";
    return 0;
}

} // namespace

// ===================== main() =====================

int main(int argc, char **argv) {
    if (sodium_init() < 0) {
        std::cerr << "libsodium initialization failed\n";
        return 1;
    }

    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    std::string cmd = argv[1];

    try {
        if (cmd == "--generate-seed") {
            return cmd_generate_seed();

        } else if (cmd == "--generate-keys") {
            std::vector<std::uint8_t> seed;
            bool have_seed = false;

            for (int i = 2; i < argc; ++i) {
                std::string arg = argv[i];
                if (arg == "--seed") {
                    if (i + 1 >= argc) {
                        std::cerr << "--seed requires a 96-hex-character argument.\n";
                        return 1;
                    }
                    std::string hex = argv[++i];
                    if (!hex_to_bytes(hex, seed)) {
                        std::cerr << "Invalid seed hex.\n";
                        return 1;
                    }
                    if (seed.size() != 48) {
                        std::cerr << "Seed must be 48 bytes (96 hex chars).\n";
                        return 1;
                    }
                    have_seed = true;
                } else {
                    std::cerr << "Unknown option for --generate-keys: " << arg << "\n";
                    return 1;
                }
            }
            return cmd_generate_keys(have_seed ? &seed : nullptr);

        } else if (cmd == "--validate-keys" || cmd == "--validade-keys") {
            return cmd_validate_keys();

        } else if (cmd == "--crypt") {
            if (argc < 3) {
                std::cerr << "--crypt requires a file path.\n";
                return 1;
            }
            return cmd_crypt(argv[2]);

        } else if (cmd == "--decrypt") {
            if (argc < 3) {
                std::cerr << "--decrypt requires a file path.\n";
                return 1;
            }
            return cmd_decrypt(argv[2]);

        } else {
            print_usage(argv[0]);
            return 1;
        }
    } catch (const std::exception &e) {
        std::cerr << "KyFrog: fatal error: " << e.what() << "\n";
        return 1;
    }
}
