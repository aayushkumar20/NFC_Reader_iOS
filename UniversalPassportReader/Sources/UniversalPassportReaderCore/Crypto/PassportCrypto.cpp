#include "PassportCrypto.hpp"
#include <CommonCrypto/CommonCrypto.h>
#include <algorithm>
#include <cctype>
#include <cstring>

std::vector<uint8_t> PassportCrypto::sha1(const std::vector<uint8_t>& data) {
    std::vector<uint8_t> hash(CC_SHA1_DIGEST_LENGTH);
    CC_SHA1(data.data(), (CC_LONG)data.size(), hash.data());
    return hash;
}

std::vector<uint8_t> PassportCrypto::sha256(const std::vector<uint8_t>& data) {
    std::vector<uint8_t> hash(CC_SHA256_DIGEST_LENGTH);
    CC_SHA256(data.data(), (CC_LONG)data.size(), hash.data());
    return hash;
}

std::vector<uint8_t> PassportCrypto::sha384(const std::vector<uint8_t>& data) {
    std::vector<uint8_t> hash(CC_SHA384_DIGEST_LENGTH);
    CC_SHA384(data.data(), (CC_LONG)data.size(), hash.data());
    return hash;
}

std::vector<uint8_t> PassportCrypto::sha512(const std::vector<uint8_t>& data) {
    std::vector<uint8_t> hash(CC_SHA512_DIGEST_LENGTH);
    CC_SHA512(data.data(), (CC_LONG)data.size(), hash.data());
    return hash;
}

std::vector<uint8_t> PassportCrypto::pad_iso9797(const std::vector<uint8_t>& data, size_t block_size) {
    if (block_size == 0) block_size = 8;
    std::vector<uint8_t> padded = data;
    padded.push_back(0x80);
    while (padded.size() % block_size != 0) {
        padded.push_back(0x00);
    }
    return padded;
}

std::vector<uint8_t> PassportCrypto::unpad_iso9797(const std::vector<uint8_t>& data) {
    if (data.empty()) return data;
    int index = (int)data.size() - 1;
    while (index >= 0) {
        if (data[index] == 0x80) {
            return std::vector<uint8_t>(data.begin(), data.begin() + index);
        } else if (data[index] == 0x00) {
            index--;
        } else {
            break;
        }
    }
    return data;
}

void PassportCrypto::adjust_des_parity(std::vector<uint8_t>& key) {
    for (uint8_t& byte : key) {
        uint8_t b = byte & 0xFE;
        int ones = 0;
        for (int i = 1; i < 8; i++) {
            if ((b >> i) & 1) ones++;
        }
        // Odd parity: total number of 1-bits in the byte must be odd
        byte = b | ((ones % 2 == 0) ? 1 : 0);
    }
}

static bool crypt(CCOperation op, CCAlgorithm alg, CCOptions options,
                  const std::vector<uint8_t>& key, const uint8_t* iv,
                  const std::vector<uint8_t>& data, std::vector<uint8_t>& out_data) {
    std::vector<uint8_t> key_bytes = key;
    if (alg == kCCAlgorithm3DES && key_bytes.size() == 16) {
        key_bytes.insert(key_bytes.end(), key_bytes.begin(), key_bytes.begin() + 8);
    }
    if (alg == kCCAlgorithmAES &&
        key_bytes.size() != kCCKeySizeAES128 &&
        key_bytes.size() != kCCKeySizeAES192 &&
        key_bytes.size() != kCCKeySizeAES256) {
        return false;
    }

    size_t out_available = data.size() + 32;
    std::vector<uint8_t> out_buffer(out_available);
    size_t out_moved = 0;

    CCCryptorStatus status = CCCrypt(
        op,
        alg,
        options,
        key_bytes.data(),
        key_bytes.size(),
        iv,
        data.data(),
        data.size(),
        out_buffer.data(),
        out_buffer.size(),
        &out_moved
    );

    if (status != kCCSuccess) {
        return false;
    }

    out_data.assign(out_buffer.begin(), out_buffer.begin() + out_moved);
    return true;
}

bool PassportCrypto::encrypt_3des_cbc(const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv,
                                      const std::vector<uint8_t>& data, std::vector<uint8_t>& out_data) {
    if (iv.size() < 8) return false;
    return crypt(kCCEncrypt, kCCAlgorithm3DES, 0, key, iv.data(), data, out_data);
}

bool PassportCrypto::decrypt_3des_cbc(const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv,
                                      const std::vector<uint8_t>& data, std::vector<uint8_t>& out_data) {
    if (iv.size() < 8) return false;
    return crypt(kCCDecrypt, kCCAlgorithm3DES, 0, key, iv.data(), data, out_data);
}

bool PassportCrypto::encrypt_3des_ecb(const std::vector<uint8_t>& key, const std::vector<uint8_t>& data,
                                      std::vector<uint8_t>& out_data) {
    return crypt(kCCEncrypt, kCCAlgorithm3DES, kCCOptionECBMode, key, nullptr, data, out_data);
}

bool PassportCrypto::encrypt_des_cbc(const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv,
                                     const std::vector<uint8_t>& data, std::vector<uint8_t>& out_data) {
    if (iv.size() < 8) return false;
    return crypt(kCCEncrypt, kCCAlgorithmDES, 0, key, iv.data(), data, out_data);
}

bool PassportCrypto::decrypt_des_ecb(const std::vector<uint8_t>& key, const std::vector<uint8_t>& data,
                                     std::vector<uint8_t>& out_data) {
    return crypt(kCCDecrypt, kCCAlgorithmDES, kCCOptionECBMode, key, nullptr, data, out_data);
}

bool PassportCrypto::encrypt_des_ecb(const std::vector<uint8_t>& key, const std::vector<uint8_t>& data,
                                     std::vector<uint8_t>& out_data) {
    return crypt(kCCEncrypt, kCCAlgorithmDES, kCCOptionECBMode, key, nullptr, data, out_data);
}

bool PassportCrypto::encrypt_aes_cbc(const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv,
                                     const std::vector<uint8_t>& data, std::vector<uint8_t>& out_data) {
    if (iv.size() < 16) return false;
    return crypt(kCCEncrypt, kCCAlgorithmAES, 0, key, iv.data(), data, out_data);
}

bool PassportCrypto::decrypt_aes_cbc(const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv,
                                     const std::vector<uint8_t>& data, std::vector<uint8_t>& out_data) {
    if (iv.size() < 16) return false;
    return crypt(kCCDecrypt, kCCAlgorithmAES, 0, key, iv.data(), data, out_data);
}

bool PassportCrypto::encrypt_aes_ecb(const std::vector<uint8_t>& key, const std::vector<uint8_t>& data,
                                     std::vector<uint8_t>& out_data) {
    return crypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionECBMode, key, nullptr, data, out_data);
}

bool PassportCrypto::decrypt_aes_ecb(const std::vector<uint8_t>& key, const std::vector<uint8_t>& data,
                                     std::vector<uint8_t>& out_data) {
    return crypt(kCCDecrypt, kCCAlgorithmAES, kCCOptionECBMode, key, nullptr, data, out_data);
}

std::vector<uint8_t> PassportCrypto::mac3(const std::vector<uint8_t>& data, const std::vector<uint8_t>& key) {
    std::vector<uint8_t> zeroes(8, 0);
    if (key.size() < 16) return zeroes;

    std::vector<uint8_t> padded = pad_iso9797(data, 8);
    std::vector<uint8_t> ka(key.begin(), key.begin() + 8);
    std::vector<uint8_t> kb(key.begin() + 8, key.begin() + 16);

    std::vector<uint8_t> cbc_result;
    if (!encrypt_des_cbc(ka, zeroes, padded, cbc_result) || cbc_result.size() < 8) {
        return zeroes;
    }

    std::vector<uint8_t> yn(cbc_result.end() - 8, cbc_result.end());

    std::vector<uint8_t> w;
    if (!decrypt_des_ecb(kb, yn, w)) {
        return zeroes;
    }

    std::vector<uint8_t> mac;
    if (!encrypt_des_ecb(ka, w, mac)) {
        return zeroes;
    }

    return mac;
}

static void cmac_left_shift_one(const std::vector<uint8_t>& input, std::vector<uint8_t>& output) {
    output.assign(16, 0);
    uint8_t overflow = 0;
    for (int i = 15; i >= 0; i--) {
        output[i] = (uint8_t)((input[i] << 1) | overflow);
        overflow = (input[i] & 0x80) ? 1 : 0;
    }
}

// RFC 4493 AES-CMAC (supports AES-128, AES-192, AES-256)
std::vector<uint8_t> PassportCrypto::aes_cmac(const std::vector<uint8_t>& data, const std::vector<uint8_t>& key) {
    std::vector<uint8_t> zero_block(16, 0);
    std::vector<uint8_t> L;
    if (!encrypt_aes_ecb(key, zero_block, L) || L.size() != 16) {
        return zero_block;
    }

    const uint8_t Rb = 0x87;
    std::vector<uint8_t> K1;
    cmac_left_shift_one(L, K1);
    if (L[0] & 0x80) K1[15] ^= Rb;

    std::vector<uint8_t> K2;
    cmac_left_shift_one(K1, K2);
    if (K1[0] & 0x80) K2[15] ^= Rb;

    size_t n = (data.size() + 15) / 16;
    bool flag = false;
    if (n == 0) {
        n = 1;
        flag = false;
    } else {
        flag = (data.size() % 16 == 0);
    }

    std::vector<uint8_t> m_last(16, 0);
    size_t last_start = (n - 1) * 16;
    size_t last_len = data.size() - last_start;
    if (flag) {
        for (size_t i = 0; i < 16; i++) {
            m_last[i] = data[last_start + i] ^ K1[i];
        }
    } else {
        for (size_t i = 0; i < last_len; i++) {
            m_last[i] = data[last_start + i];
        }
        m_last[last_len] = 0x80;
        for (size_t i = 0; i < 16; i++) {
            m_last[i] ^= K2[i];
        }
    }

    std::vector<uint8_t> x(16, 0);
    std::vector<uint8_t> y(16, 0);
    std::vector<uint8_t> next_x;
    for (size_t i = 0; i < n - 1; i++) {
        size_t offset = i * 16;
        for (size_t j = 0; j < 16; j++) {
            y[j] = x[j] ^ data[offset + j];
        }
        if (!encrypt_aes_ecb(key, y, next_x) || next_x.size() != 16) {
            return zero_block;
        }
        x = next_x;
    }

    for (size_t j = 0; j < 16; j++) {
        y[j] = x[j] ^ m_last[j];
    }
    std::vector<uint8_t> tag;
    if (!encrypt_aes_ecb(key, y, tag) || tag.size() != 16) {
        return zero_block;
    }
    return tag;
}

std::string PassportCrypto::mrz_check_digit(const std::string& input) {
    int weights[] = {7, 3, 1};
    int sum = 0;

    for (size_t i = 0; i < input.length(); i++) {
        unsigned char c = (unsigned char)std::toupper((unsigned char)input[i]);
        int val = 0;
        if (c >= '0' && c <= '9') {
            val = c - '0';
        } else if (c >= 'A' && c <= 'Z') {
            val = c - 'A' + 10;
        } else {
            val = 0; // '<' filler
        }
        sum += val * weights[i % 3];
    }

    return std::to_string(sum % 10);
}

std::string PassportCrypto::pad_mrz_string(const std::string& input, int length) {
    std::string str = input;
    std::transform(str.begin(), str.end(), str.begin(), [](unsigned char c) {
        return (char)std::toupper(c);
    });
    std::replace(str.begin(), str.end(), ' ', '<');

    if ((int)str.length() > length) {
        return str.substr(0, length);
    } else {
        while ((int)str.length() < length) {
            str.push_back('<');
        }
    }
    return str;
}

std::string PassportCrypto::build_mrz_info(const std::string& doc_num, const std::string& dob, const std::string& doe) {
    std::string clean_doc = pad_mrz_string(doc_num, 9);
    std::string clean_dob = pad_mrz_string(dob, 6);
    std::string clean_doe = pad_mrz_string(doe, 6);

    std::string doc_check = mrz_check_digit(clean_doc);
    std::string dob_check = mrz_check_digit(clean_dob);
    std::string doe_check = mrz_check_digit(clean_doe);

    return clean_doc + doc_check + clean_dob + dob_check + clean_doe + doe_check;
}

std::vector<uint8_t> PassportCrypto::derive_kdf_key(const std::vector<uint8_t>& key_seed, uint32_t counter,
                                                    bool use_sha256, size_t key_len, bool apply_des_parity) {
    std::vector<uint8_t> input = key_seed;
    input.push_back((uint8_t)((counter >> 24) & 0xFF));
    input.push_back((uint8_t)((counter >> 16) & 0xFF));
    input.push_back((uint8_t)((counter >> 8) & 0xFF));
    input.push_back((uint8_t)(counter & 0xFF));

    std::vector<uint8_t> digest = use_sha256 ? sha256(input) : sha1(input);
    if (key_len > digest.size()) {
        key_len = digest.size();
    }
    std::vector<uint8_t> key(digest.begin(), digest.begin() + key_len);
    if (apply_des_parity) {
        adjust_des_parity(key);
    }
    return key;
}

void PassportCrypto::derive_bac_keys(const std::string& doc_num, const std::string& dob, const std::string& doe,
                                     std::vector<uint8_t>& out_enc, std::vector<uint8_t>& out_mac) {
    std::string info = build_mrz_info(doc_num, dob, doe);
    std::vector<uint8_t> info_bytes(info.begin(), info.end());

    std::vector<uint8_t> hash = sha1(info_bytes);
    std::vector<uint8_t> k_seed(hash.begin(), hash.begin() + 16);

    out_enc = derive_kdf_key(k_seed, 1, false, 16, true);
    out_mac = derive_kdf_key(k_seed, 2, false, 16, true);
}
