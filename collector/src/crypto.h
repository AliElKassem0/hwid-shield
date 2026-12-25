#pragma once

#include <Windows.h>
#include <wincrypt.h>
#include <string>

namespace hwid::crypto {

class CryptoContext {
public:
    CryptoContext() noexcept;
    ~CryptoContext();

    CryptoContext(const CryptoContext&) = delete;
    CryptoContext& operator=(const CryptoContext&) = delete;
    CryptoContext(CryptoContext&& other) noexcept;
    CryptoContext& operator=(CryptoContext&& other) noexcept;

    [[nodiscard]] HCRYPTPROV get() const noexcept;
    [[nodiscard]] bool valid() const noexcept;
    explicit operator bool() const noexcept;

private:
    HCRYPTPROV prov_ = 0;
};

class CryptoHash {
public:
    CryptoHash() noexcept = default;
    CryptoHash(HCRYPTPROV prov, ALG_ID alg) noexcept;
    ~CryptoHash();

    CryptoHash(const CryptoHash&) = delete;
    CryptoHash& operator=(const CryptoHash&) = delete;
    CryptoHash(CryptoHash&& other) noexcept;
    CryptoHash& operator=(CryptoHash&& other) noexcept;

    [[nodiscard]] bool valid() const noexcept;
    [[nodiscard]] bool update(const void* data, DWORD len) noexcept;
    [[nodiscard]] std::string finalize();

private:
    HCRYPTHASH hash_ = 0;
};

[[nodiscard]] std::string sha256(const std::string& input);

} // namespace hwid::crypto
