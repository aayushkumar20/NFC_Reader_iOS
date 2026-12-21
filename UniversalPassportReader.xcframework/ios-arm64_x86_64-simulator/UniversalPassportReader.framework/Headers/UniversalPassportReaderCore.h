#ifndef UNIVERSAL_PASSPORT_READER_CORE_H
#define UNIVERSAL_PASSPORT_READER_CORE_H

#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

// BAC Key Derivation API (applies ICAO odd DES parity)
void core_derive_bac_keys(const char* doc_num, const char* dob, const char* doe,
                          uint8_t* out_enc_key, uint8_t* out_mac_key);

// Odd DES parity adjustment API
void core_adjust_des_parity(uint8_t* key, int key_len);

// ICAO 9303 KDF API (c=1 enc, c=2 mac, c=3 PACE pi)
int core_derive_kdf_key(const uint8_t* key_seed, int key_seed_len,
                        uint32_t counter, bool use_sha256,
                        int key_len, bool apply_des_parity,
                        uint8_t* out_key);

// Builds MRZ_information string: docNum(9)+check+dob(6)+check+doe(6)+check
void core_build_mrz_info(const char* doc_num, const char* dob, const char* doe,
                         char* out_mrz_info);

// Check Digit API
void core_mrz_check_digit(const char* input, char* out_check_digit);

// Retail MAC calculation API (ISO 9797-1 Alg 3)
void core_compute_retail_mac(const uint8_t* data, int data_len,
                             const uint8_t* key, int key_len,
                             uint8_t* out_mac);

// AES-CMAC calculation API (RFC 4493, outputs 16 bytes)
void core_compute_aes_cmac(const uint8_t* data, int data_len,
                           const uint8_t* key, int key_len,
                           uint8_t* out_mac);

// 3DES CBC/ECB APIs
bool core_encrypt_3des_cbc(const uint8_t* key, int key_len,
                           const uint8_t* iv, int iv_len,
                           const uint8_t* data, int data_len,
                           uint8_t* out_data, int* out_len);

bool core_decrypt_3des_cbc(const uint8_t* key, int key_len,
                           const uint8_t* iv, int iv_len,
                           const uint8_t* data, int data_len,
                           uint8_t* out_data, int* out_len);

bool core_encrypt_3des_ecb(const uint8_t* key, int key_len,
                           const uint8_t* data, int data_len,
                           uint8_t* out_data, int* out_len);

// AES CBC/ECB APIs (supports 128, 192, 256-bit keys)
bool core_encrypt_aes_cbc(const uint8_t* key, int key_len,
                          const uint8_t* iv, int iv_len,
                          const uint8_t* data, int data_len,
                          uint8_t* out_data, int* out_len);

bool core_decrypt_aes_cbc(const uint8_t* key, int key_len,
                          const uint8_t* iv, int iv_len,
                          const uint8_t* data, int data_len,
                          uint8_t* out_data, int* out_len);

bool core_encrypt_aes_ecb(const uint8_t* key, int key_len,
                          const uint8_t* data, int data_len,
                          uint8_t* out_data, int* out_len);

bool core_decrypt_aes_ecb(const uint8_t* key, int key_len,
                          const uint8_t* data, int data_len,
                          uint8_t* out_data, int* out_len);

// PACE ECDH-GM APIs (supports NIST P-256/384/521 and Brainpool P256r1/320r1/384r1/512r1)
int core_ec_field_bytes(int curve_id);
bool core_ec_verify_curve_params(int curve_id);
int core_ec_match_curve_id(const uint8_t* p, int p_len, const uint8_t* n, int n_len);

bool core_ecdh_generate_keypair(int curve_id,
                                uint8_t* out_priv, int* out_priv_len,
                                uint8_t* out_pub, int* out_pub_len);

bool core_pace_ecdh_gm_step2(int curve_id,
                             const uint8_t* nonce_s, int nonce_s_len,
                             const uint8_t* sk_map, int sk_map_len,
                             const uint8_t* pk_picc_map, int pk_picc_map_len,
                             uint8_t* out_sk_eph, int* out_sk_eph_len,
                             uint8_t* out_pk_pcd_eph, int* out_pk_pcd_eph_len);

bool core_pace_ecdh_compute_secret(int curve_id,
                                   const uint8_t* sk_eph, int sk_eph_len,
                                   const uint8_t* pk_picc_eph, int pk_picc_eph_len,
                                   uint8_t* out_secret, int* out_secret_len);

// PACE DH-GM APIs (MODP 1024/2048)
bool core_dh_generate_keypair(int group_id,
                              uint8_t* out_priv, int* out_priv_len,
                              uint8_t* out_pub, int* out_pub_len);

bool core_pace_dh_gm_step2(int group_id,
                           const uint8_t* nonce_s, int nonce_s_len,
                           const uint8_t* sk_map, int sk_map_len,
                           const uint8_t* pk_picc_map, int pk_picc_map_len,
                           uint8_t* out_sk_eph, int* out_sk_eph_len,
                           uint8_t* out_pk_pcd_eph, int* out_pk_pcd_eph_len);

bool core_pace_dh_compute_secret(int group_id,
                                 const uint8_t* sk_eph, int sk_eph_len,
                                 const uint8_t* pk_picc_eph, int pk_picc_eph_len,
                                 uint8_t* out_secret, int* out_secret_len);

// Active Authentication RSA & ECDSA verification APIs
bool core_mod_pow(const uint8_t* base, int base_len,
                  const uint8_t* exp, int exp_len,
                  const uint8_t* mod, int mod_len,
                  uint8_t* out_data, int* out_len);

bool core_ecdsa_verify_digest(int curve_id,
                              const uint8_t* pub_uncompressed, int pub_len,
                              const uint8_t* digest, int digest_len,
                              const uint8_t* sig_r, int sig_r_len,
                              const uint8_t* sig_s, int sig_s_len);

// TLV Node lookup API
int core_find_tlv_node(const uint8_t* bytes, int bytes_len, uint32_t tag,
                       uint8_t* out_val, int max_val_len);

// JPEG image extractor API
int core_extract_jpeg_bytes(const uint8_t* bytes, int bytes_len,
                            uint8_t* out_jpeg, int max_jpeg_len);

#ifdef __cplusplus
}
#endif

#endif // UNIVERSAL_PASSPORT_READER_CORE_H
