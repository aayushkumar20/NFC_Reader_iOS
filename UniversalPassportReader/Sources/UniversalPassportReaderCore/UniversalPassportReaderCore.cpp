#include "include/UniversalPassportReaderCore.h"
#include "Crypto/PassportCrypto.hpp"
#include "Crypto/ECMath.hpp"
#include "NFC/ASN1Parser.hpp"
#include <string.h>
#include <string>
#include <vector>

void core_derive_bac_keys(const char* doc_num, const char* dob, const char* doe,
                          uint8_t* out_enc_key, uint8_t* out_mac_key) {
    std::vector<uint8_t> enc;
    std::vector<uint8_t> mac;
    PassportCrypto::derive_bac_keys(std::string(doc_num), std::string(dob), std::string(doe), enc, mac);

    memcpy(out_enc_key, enc.data(), 16);
    memcpy(out_mac_key, mac.data(), 16);
}

void core_adjust_des_parity(uint8_t* key, int key_len) {
    std::vector<uint8_t> k(key, key + key_len);
    PassportCrypto::adjust_des_parity(k);
    memcpy(key, k.data(), k.size());
}

int core_derive_kdf_key(const uint8_t* key_seed, int key_seed_len,
                        uint32_t counter, bool use_sha256,
                        int key_len, bool apply_des_parity,
                        uint8_t* out_key) {
    std::vector<uint8_t> seed(key_seed, key_seed + key_seed_len);
    std::vector<uint8_t> key = PassportCrypto::derive_kdf_key(seed, counter, use_sha256, (size_t)key_len, apply_des_parity);
    memcpy(out_key, key.data(), key.size());
    return (int)key.size();
}

void core_build_mrz_info(const char* doc_num, const char* dob, const char* doe,
                         char* out_mrz_info) {
    std::string info = PassportCrypto::build_mrz_info(std::string(doc_num), std::string(dob), std::string(doe));
    strcpy(out_mrz_info, info.c_str());
}

void core_mrz_check_digit(const char* input, char* out_check_digit) {
    std::string res = PassportCrypto::mrz_check_digit(std::string(input));
    strcpy(out_check_digit, res.c_str());
}

void core_compute_retail_mac(const uint8_t* data, int data_len,
                             const uint8_t* key, int key_len,
                             uint8_t* out_mac) {
    std::vector<uint8_t> data_vec(data, data + data_len);
    std::vector<uint8_t> key_vec(key, key + key_len);

    std::vector<uint8_t> mac = PassportCrypto::mac3(data_vec, key_vec);
    memcpy(out_mac, mac.data(), 8);
}

void core_compute_aes_cmac(const uint8_t* data, int data_len,
                           const uint8_t* key, int key_len,
                           uint8_t* out_mac) {
    std::vector<uint8_t> data_vec(data, data + data_len);
    std::vector<uint8_t> key_vec(key, key + key_len);

    std::vector<uint8_t> mac = PassportCrypto::aes_cmac(data_vec, key_vec);
    memcpy(out_mac, mac.data(), 16);
}

bool core_encrypt_3des_cbc(const uint8_t* key, int key_len,
                           const uint8_t* iv, int iv_len,
                           const uint8_t* data, int data_len,
                           uint8_t* out_data, int* out_len) {
    std::vector<uint8_t> key_vec(key, key + key_len);
    std::vector<uint8_t> iv_vec(iv, iv + iv_len);
    std::vector<uint8_t> data_vec(data, data + data_len);
    std::vector<uint8_t> out;

    bool ok = PassportCrypto::encrypt_3des_cbc(key_vec, iv_vec, data_vec, out);
    if (ok) {
        memcpy(out_data, out.data(), out.size());
        *out_len = (int)out.size();
    }
    return ok;
}

bool core_decrypt_3des_cbc(const uint8_t* key, int key_len,
                           const uint8_t* iv, int iv_len,
                           const uint8_t* data, int data_len,
                           uint8_t* out_data, int* out_len) {
    std::vector<uint8_t> key_vec(key, key + key_len);
    std::vector<uint8_t> iv_vec(iv, iv + iv_len);
    std::vector<uint8_t> data_vec(data, data + data_len);
    std::vector<uint8_t> out;

    bool ok = PassportCrypto::decrypt_3des_cbc(key_vec, iv_vec, data_vec, out);
    if (ok) {
        memcpy(out_data, out.data(), out.size());
        *out_len = (int)out.size();
    }
    return ok;
}

bool core_encrypt_3des_ecb(const uint8_t* key, int key_len,
                           const uint8_t* data, int data_len,
                           uint8_t* out_data, int* out_len) {
    std::vector<uint8_t> key_vec(key, key + key_len);
    std::vector<uint8_t> data_vec(data, data + data_len);
    std::vector<uint8_t> out;

    bool ok = PassportCrypto::encrypt_3des_ecb(key_vec, data_vec, out);
    if (ok) {
        memcpy(out_data, out.data(), out.size());
        *out_len = (int)out.size();
    }
    return ok;
}

bool core_encrypt_aes_cbc(const uint8_t* key, int key_len,
                          const uint8_t* iv, int iv_len,
                          const uint8_t* data, int data_len,
                          uint8_t* out_data, int* out_len) {
    std::vector<uint8_t> key_vec(key, key + key_len);
    std::vector<uint8_t> iv_vec(iv, iv + iv_len);
    std::vector<uint8_t> data_vec(data, data + data_len);
    std::vector<uint8_t> out;

    bool ok = PassportCrypto::encrypt_aes_cbc(key_vec, iv_vec, data_vec, out);
    if (ok) {
        memcpy(out_data, out.data(), out.size());
        *out_len = (int)out.size();
    }
    return ok;
}

bool core_decrypt_aes_cbc(const uint8_t* key, int key_len,
                          const uint8_t* iv, int iv_len,
                          const uint8_t* data, int data_len,
                          uint8_t* out_data, int* out_len) {
    std::vector<uint8_t> key_vec(key, key + key_len);
    std::vector<uint8_t> iv_vec(iv, iv + iv_len);
    std::vector<uint8_t> data_vec(data, data + data_len);
    std::vector<uint8_t> out;

    bool ok = PassportCrypto::decrypt_aes_cbc(key_vec, iv_vec, data_vec, out);
    if (ok) {
        memcpy(out_data, out.data(), out.size());
        *out_len = (int)out.size();
    }
    return ok;
}

bool core_encrypt_aes_ecb(const uint8_t* key, int key_len,
                          const uint8_t* data, int data_len,
                          uint8_t* out_data, int* out_len) {
    std::vector<uint8_t> key_vec(key, key + key_len);
    std::vector<uint8_t> data_vec(data, data + data_len);
    std::vector<uint8_t> out;

    bool ok = PassportCrypto::encrypt_aes_ecb(key_vec, data_vec, out);
    if (ok) {
        memcpy(out_data, out.data(), out.size());
        *out_len = (int)out.size();
    }
    return ok;
}

bool core_decrypt_aes_ecb(const uint8_t* key, int key_len,
                          const uint8_t* data, int data_len,
                          uint8_t* out_data, int* out_len) {
    std::vector<uint8_t> key_vec(key, key + key_len);
    std::vector<uint8_t> data_vec(data, data + data_len);
    std::vector<uint8_t> out;

    bool ok = PassportCrypto::decrypt_aes_ecb(key_vec, data_vec, out);
    if (ok) {
        memcpy(out_data, out.data(), out.size());
        *out_len = (int)out.size();
    }
    return ok;
}

int core_ec_field_bytes(int curve_id) {
    return ECMath::curve_field_bytes(curve_id);
}

bool core_ec_verify_curve_params(int curve_id) {
    return ECMath::verify_curve_params(curve_id);
}

int core_ec_match_curve_id(const uint8_t* p, int p_len, const uint8_t* n, int n_len) {
    std::vector<uint8_t> pv(p, p + p_len);
    std::vector<uint8_t> nv(n, n + n_len);
    return ECMath::match_curve_id(pv, nv);
}

bool core_ecdh_generate_keypair(int curve_id,
                                uint8_t* out_priv, int* out_priv_len,
                                uint8_t* out_pub, int* out_pub_len) {
    std::vector<uint8_t> priv, pub;
    if (!ECMath::ecdh_generate_keypair(curve_id, priv, pub)) return false;
    memcpy(out_priv, priv.data(), priv.size());
    *out_priv_len = (int)priv.size();
    memcpy(out_pub, pub.data(), pub.size());
    *out_pub_len = (int)pub.size();
    return true;
}

bool core_pace_ecdh_gm_step2(int curve_id,
                             const uint8_t* nonce_s, int nonce_s_len,
                             const uint8_t* sk_map, int sk_map_len,
                             const uint8_t* pk_picc_map, int pk_picc_map_len,
                             uint8_t* out_sk_eph, int* out_sk_eph_len,
                             uint8_t* out_pk_pcd_eph, int* out_pk_pcd_eph_len) {
    std::vector<uint8_t> s(nonce_s, nonce_s + nonce_s_len);
    std::vector<uint8_t> skm(sk_map, sk_map + sk_map_len);
    std::vector<uint8_t> pkm(pk_picc_map, pk_picc_map + pk_picc_map_len);
    std::vector<uint8_t> sk_eph, pk_eph;
    if (!ECMath::pace_ecdh_gm_step2(curve_id, s, skm, pkm, sk_eph, pk_eph)) return false;
    memcpy(out_sk_eph, sk_eph.data(), sk_eph.size());
    *out_sk_eph_len = (int)sk_eph.size();
    memcpy(out_pk_pcd_eph, pk_eph.data(), pk_eph.size());
    *out_pk_pcd_eph_len = (int)pk_eph.size();
    return true;
}

bool core_pace_ecdh_compute_secret(int curve_id,
                                   const uint8_t* sk_eph, int sk_eph_len,
                                   const uint8_t* pk_picc_eph, int pk_picc_eph_len,
                                   uint8_t* out_secret, int* out_secret_len) {
    std::vector<uint8_t> ske(sk_eph, sk_eph + sk_eph_len);
    std::vector<uint8_t> pke(pk_picc_eph, pk_picc_eph + pk_picc_eph_len);
    std::vector<uint8_t> secret;
    if (!ECMath::pace_ecdh_compute_secret(curve_id, ske, pke, secret)) return false;
    memcpy(out_secret, secret.data(), secret.size());
    *out_secret_len = (int)secret.size();
    return true;
}

bool core_dh_generate_keypair(int group_id,
                              uint8_t* out_priv, int* out_priv_len,
                              uint8_t* out_pub, int* out_pub_len) {
    std::vector<uint8_t> priv, pub;
    if (!ECMath::dh_generate_keypair(group_id, priv, pub)) return false;
    memcpy(out_priv, priv.data(), priv.size());
    *out_priv_len = (int)priv.size();
    memcpy(out_pub, pub.data(), pub.size());
    *out_pub_len = (int)pub.size();
    return true;
}

bool core_pace_dh_gm_step2(int group_id,
                           const uint8_t* nonce_s, int nonce_s_len,
                           const uint8_t* sk_map, int sk_map_len,
                           const uint8_t* pk_picc_map, int pk_picc_map_len,
                           uint8_t* out_sk_eph, int* out_sk_eph_len,
                           uint8_t* out_pk_pcd_eph, int* out_pk_pcd_eph_len) {
    std::vector<uint8_t> s(nonce_s, nonce_s + nonce_s_len);
    std::vector<uint8_t> skm(sk_map, sk_map + sk_map_len);
    std::vector<uint8_t> pkm(pk_picc_map, pk_picc_map + pk_picc_map_len);
    std::vector<uint8_t> sk_eph, pk_eph;
    if (!ECMath::pace_dh_gm_step2(group_id, s, skm, pkm, sk_eph, pk_eph)) return false;
    memcpy(out_sk_eph, sk_eph.data(), sk_eph.size());
    *out_sk_eph_len = (int)sk_eph.size();
    memcpy(out_pk_pcd_eph, pk_eph.data(), pk_eph.size());
    *out_pk_pcd_eph_len = (int)pk_eph.size();
    return true;
}

bool core_pace_dh_compute_secret(int group_id,
                                 const uint8_t* sk_eph, int sk_eph_len,
                                 const uint8_t* pk_picc_eph, int pk_picc_eph_len,
                                 uint8_t* out_secret, int* out_secret_len) {
    std::vector<uint8_t> ske(sk_eph, sk_eph + sk_eph_len);
    std::vector<uint8_t> pke(pk_picc_eph, pk_picc_eph + pk_picc_eph_len);
    std::vector<uint8_t> secret;
    if (!ECMath::pace_dh_compute_secret(group_id, ske, pke, secret)) return false;
    memcpy(out_secret, secret.data(), secret.size());
    *out_secret_len = (int)secret.size();
    return true;
}

bool core_mod_pow(const uint8_t* base, int base_len,
                  const uint8_t* exp, int exp_len,
                  const uint8_t* mod, int mod_len,
                  uint8_t* out_data, int* out_len) {
    std::vector<uint8_t> bv(base, base + base_len);
    std::vector<uint8_t> ev(exp, exp + exp_len);
    std::vector<uint8_t> mv(mod, mod + mod_len);
    std::vector<uint8_t> out;
    if (!ECMath::mod_pow(bv, ev, mv, out)) return false;
    memcpy(out_data, out.data(), out.size());
    *out_len = (int)out.size();
    return true;
}

bool core_ecdsa_verify_digest(int curve_id,
                              const uint8_t* pub_uncompressed, int pub_len,
                              const uint8_t* digest, int digest_len,
                              const uint8_t* sig_r, int sig_r_len,
                              const uint8_t* sig_s, int sig_s_len) {
    std::vector<uint8_t> pub(pub_uncompressed, pub_uncompressed + pub_len);
    std::vector<uint8_t> d(digest, digest + digest_len);
    std::vector<uint8_t> r(sig_r, sig_r + sig_r_len);
    std::vector<uint8_t> s(sig_s, sig_s + sig_s_len);
    return ECMath::ecdsa_verify_digest(curve_id, pub, d, r, s);
}

int core_find_tlv_node(const uint8_t* bytes, int bytes_len, uint32_t tag,
                       uint8_t* out_val, int max_val_len) {
    std::vector<uint8_t> bytes_vec(bytes, bytes + bytes_len);
    std::vector<TLVNodeCpp> nodes = ASN1ParserCpp::parse(bytes_vec);
    TLVNodeCpp found;

    if (ASN1ParserCpp::find_node(tag, nodes, found)) {
        int copy_len = (int)found.value.size();
        if (copy_len > max_val_len) copy_len = max_val_len;
        memcpy(out_val, found.value.data(), copy_len);
        return (int)found.value.size();
    }
    return -1;
}

int core_extract_jpeg_bytes(const uint8_t* bytes, int bytes_len,
                            uint8_t* out_jpeg, int max_jpeg_len) {
    std::vector<uint8_t> bytes_vec(bytes, bytes + bytes_len);
    std::vector<uint8_t> jpeg = ASN1ParserCpp::extract_jpeg_bytes(bytes_vec);

    if (!jpeg.empty()) {
        int copy_len = (int)jpeg.size();
        if (copy_len > max_jpeg_len) copy_len = max_jpeg_len;
        memcpy(out_jpeg, jpeg.data(), copy_len);
        return (int)jpeg.size();
    }
    return -1;
}
