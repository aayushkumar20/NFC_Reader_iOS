#pragma once
#include <vector>
#include <stdint.h>

// ICAO Doc 9303 standardized domain parameter IDs
enum DomainParameterID : int {
    DP_MODP_1024 = 1,
    DP_MODP_2048 = 2,
    DP_NIST_P256 = 12,
    DP_BRAINPOOL_P256R1 = 13,
    DP_NIST_P384 = 15,
    DP_BRAINPOOL_P320R1 = 16,
    DP_BRAINPOOL_P384R1 = 17,
    DP_NIST_P521 = 18,
    DP_BRAINPOOL_P512R1 = 19
};

class ECMath {
public:
    // PACE-ECDH-GM (Generic Mapping) helpers:
    // Generates an ephemeral keypair (priv, pub_uncompressed_04_x_y) on the given ICAO curve.
    static bool ecdh_generate_keypair(int curve_id,
                                      std::vector<uint8_t>& out_priv,
                                      std::vector<uint8_t>& out_pub_uncompressed);

    // Computes PACE-ECDH-GM mapped generator G' = s*G + (sk_map * PK_picc_map)
    // and generates the second-phase ephemeral keypair on G'.
    static bool pace_ecdh_gm_step2(int curve_id,
                                  const std::vector<uint8_t>& nonce_s,
                                  const std::vector<uint8_t>& sk_map,
                                  const std::vector<uint8_t>& pk_picc_map_uncompressed,
                                  std::vector<uint8_t>& out_sk_eph,
                                  std::vector<uint8_t>& out_pk_pcd_eph_uncompressed);

    // Computes shared secret K = x(sk_eph * PK_picc_eph) for PACE-ECDH-GM.
    static bool pace_ecdh_compute_secret(int curve_id,
                                         const std::vector<uint8_t>& sk_eph,
                                         const std::vector<uint8_t>& pk_picc_eph_uncompressed,
                                         std::vector<uint8_t>& out_secret_x);

    // PACE-DH-GM (MODP 1024/2048) helpers:
    static bool dh_generate_keypair(int group_id,
                                    std::vector<uint8_t>& out_priv,
                                    std::vector<uint8_t>& out_pub);

    static bool pace_dh_gm_step2(int group_id,
                                 const std::vector<uint8_t>& nonce_s,
                                 const std::vector<uint8_t>& sk_map,
                                 const std::vector<uint8_t>& pk_picc_map,
                                 std::vector<uint8_t>& out_sk_eph,
                                 std::vector<uint8_t>& out_pk_pcd_eph);

    static bool pace_dh_compute_secret(int group_id,
                                       const std::vector<uint8_t>& sk_eph,
                                       const std::vector<uint8_t>& pk_picc_eph,
                                       std::vector<uint8_t>& out_secret);

    // Active Authentication helpers:
    // Raw RSA public operation: out = base^exp mod mod (big-endian unsigned byte arrays)
    static bool mod_pow(const std::vector<uint8_t>& base,
                        const std::vector<uint8_t>& exp,
                        const std::vector<uint8_t>& mod,
                        std::vector<uint8_t>& out);

    // ECDSA raw (r || s) verification over a pre-hashed digest on any supported ICAO curve
    static bool ecdsa_verify_digest(int curve_id,
                                    const std::vector<uint8_t>& pub_uncompressed,
                                    const std::vector<uint8_t>& digest,
                                    const std::vector<uint8_t>& sig_r,
                                    const std::vector<uint8_t>& sig_s);

    // Verifies that curve base point G is on curve and n*G == infinity (for tests)
    static bool verify_curve_params(int curve_id);

    // Returns coordinate byte length for curve (32, 40, 48, 64, 66) or 0 if unsupported
    static int curve_field_bytes(int curve_id);

    // Matches custom curve parameters (p, a, b, gx, gy, n) to an ICAO curve ID, or 0 if unknown
    static int match_curve_id(const std::vector<uint8_t>& p,
                              const std::vector<uint8_t>& n);
};
