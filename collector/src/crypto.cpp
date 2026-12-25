#include "crypto.h"
#include "types.h"

#include <array>
#include <utility>
#include <cstdint>

namespace hwid::crypto {

constexpr DWORD sha256_hash_size = 32;

// --- CryptoContext ---

CryptoContext::CryptoContext() noexcept {
    CryptAcquireContextW(&prov_, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
}

CryptoContext::~CryptoContext() {
    if (prov_ != 0) CryptReleaseContext(prov_, 0);
}

CryptoContext::CryptoContext(CryptoContext&& other) noexcept
    : prov_(std::exchange(other.prov_, 0)) {}

CryptoContext& CryptoContext::operator=(CryptoContext&& other) noexcept {
    if (this != &other) {
        if (prov_ != 0) CryptReleaseContext(prov_, 0);
        prov_ = std::exchange(other.prov_, 0);
    }
    return *this;
}

HCRYPTPROV CryptoContext::get() const noexcept { return prov_; }
bool CryptoContext::valid() const noexcept { return prov_ != 0; }
CryptoContext::operator bool() const noexcept { return valid(); }

// --- CryptoHash ---

CryptoHash::CryptoHash(HCRYPTPROV prov, ALG_ID alg) noexcept {
    CryptCreateHash(prov, alg, 0, 0, &hash_);
}

CryptoHash::~CryptoHash() {
    if (hash_ != 0) CryptDestroyHash(hash_);
}

CryptoHash::CryptoHash(CryptoHash&& other) noexcept
    : hash_(std::exchange(other.hash_, 0)) {}

CryptoHash& CryptoHash::operator=(CryptoHash&& other) noexcept {
    if (this != &other) {
        if (hash_ != 0) CryptDestroyHash(hash_);
        hash_ = std::exchange(other.hash_, 0);
    }
    return *this;
}

bool CryptoHash::valid() const noexcept { return hash_ != 0; }

bool CryptoHash::update(const void* data, DWORD len) noexcept {
    if (hash_ == 0) return false;
    return CryptHashData(hash_, static_cast<const BYTE*>(data), len, 0) != FALSE;
}

std::string CryptoHash::finalize() {
    if (hash_ == 0) return {};

    std::array<uint8_t, sha256_hash_size> buffer{};
    DWORD size = static_cast<DWORD>(buffer.size());

    if (!CryptGetHashParam(hash_, HP_HASHVAL, buffer.data(), &size, 0)) {
        return {};
    }

    return bytes_to_hex(buffer.data(), size);
}

// --- Free function ---

std::string sha256(const std::string& input) {
    CryptoContext ctx;
    if (!ctx) return {};

    CryptoHash hash(ctx.get(), CALG_SHA_256);
    if (!hash.valid()) return {};

    if (!hash.update(input.data(), static_cast<DWORD>(input.size()))) {
        return {};
    }

    return hash.finalize();
}

} // namespace hwid::crypto
