#include "ECMath.hpp"
#include <Security/SecRandom.h>
#include <algorithm>
#include <cstring>

namespace {

// Little-endian base-2^32 arbitrary precision unsigned integer
struct BigUInt {
    std::vector<uint32_t> d; // d[0] is least significant; no trailing zero words

    BigUInt() = default;
    explicit BigUInt(uint32_t v) { if (v) d.push_back(v); }

    bool is_zero() const { return d.empty(); }
    bool is_one() const { return d.size() == 1 && d[0] == 1; }
    bool is_odd() const { return !d.empty() && (d[0] & 1) != 0; }

    void trim() {
        while (!d.empty() && d.back() == 0) d.pop_back();
    }

    size_t bit_length() const {
        if (d.empty()) return 0;
        uint32_t top = d.back();
        size_t bits = (d.size() - 1) * 32;
        while (top) { bits++; top >>= 1; }
        return bits;
    }

    bool get_bit(size_t i) const {
        size_t w = i / 32;
        if (w >= d.size()) return false;
        return ((d[w] >> (i % 32)) & 1) != 0;
    }

    static BigUInt from_be_bytes(const uint8_t* data, size_t len) {
        BigUInt r;
        size_t words = (len + 3) / 4;
        r.d.assign(words, 0);
        for (size_t i = 0; i < len; i++) {
            size_t from_end = len - 1 - i;
            r.d[from_end / 4] |= ((uint32_t)data[i]) << ((from_end % 4) * 8);
        }
        r.trim();
        return r;
    }

    static BigUInt from_be_bytes(const std::vector<uint8_t>& v) {
        return from_be_bytes(v.data(), v.size());
    }

    static int hex_val(char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    }

    static BigUInt from_hex(const char* hex) {
        std::vector<uint8_t> bytes;
        size_t n = std::strlen(hex);
        std::vector<char> clean;
        clean.reserve(n);
        for (size_t i = 0; i < n; i++) {
            if (hex_val(hex[i]) >= 0) clean.push_back(hex[i]);
        }
        if (clean.size() % 2 == 1) clean.insert(clean.begin(), '0');
        bytes.reserve(clean.size() / 2);
        for (size_t i = 0; i < clean.size(); i += 2) {
            bytes.push_back((uint8_t)((hex_val(clean[i]) << 4) | hex_val(clean[i + 1])));
        }
        return from_be_bytes(bytes);
    }

    std::vector<uint8_t> to_be_bytes(size_t fixed_len = 0) const {
        size_t raw_len = (bit_length() + 7) / 8;
        size_t len = fixed_len > 0 ? fixed_len : raw_len;
        if (len == 0) return {};
        std::vector<uint8_t> out(len, 0);
        for (size_t i = 0; i < len && i < raw_len; i++) {
            uint32_t w = d[i / 4];
            out[len - 1 - i] = (uint8_t)((w >> ((i % 4) * 8)) & 0xFF);
        }
        return out;
    }

    static int cmp(const BigUInt& a, const BigUInt& b) {
        if (a.d.size() != b.d.size()) return a.d.size() < b.d.size() ? -1 : 1;
        for (size_t i = a.d.size(); i-- > 0;) {
            if (a.d[i] != b.d[i]) return a.d[i] < b.d[i] ? -1 : 1;
        }
        return 0;
    }

    bool operator==(const BigUInt& o) const { return cmp(*this, o) == 0; }
    bool operator!=(const BigUInt& o) const { return cmp(*this, o) != 0; }
    bool operator<(const BigUInt& o) const { return cmp(*this, o) < 0; }
    bool operator>(const BigUInt& o) const { return cmp(*this, o) > 0; }
    bool operator<=(const BigUInt& o) const { return cmp(*this, o) <= 0; }
    bool operator>=(const BigUInt& o) const { return cmp(*this, o) >= 0; }

    static BigUInt add(const BigUInt& a, const BigUInt& b) {
        BigUInt r;
        size_t n = std::max(a.d.size(), b.d.size());
        r.d.resize(n + 1, 0);
        uint64_t carry = 0;
        for (size_t i = 0; i < n; i++) {
            uint64_t sum = carry;
            if (i < a.d.size()) sum += a.d[i];
            if (i < b.d.size()) sum += b.d[i];
            r.d[i] = (uint32_t)sum;
            carry = sum >> 32;
        }
        r.d[n] = (uint32_t)carry;
        r.trim();
        return r;
    }

    // Assumes a >= b
    static BigUInt sub(const BigUInt& a, const BigUInt& b) {
        BigUInt r;
        r.d.resize(a.d.size(), 0);
        int64_t borrow = 0;
        for (size_t i = 0; i < a.d.size(); i++) {
            int64_t diff = (int64_t)a.d[i] - borrow - (i < b.d.size() ? (int64_t)b.d[i] : 0);
            if (diff < 0) {
                diff += ((int64_t)1 << 32);
                borrow = 1;
            } else {
                borrow = 0;
            }
            r.d[i] = (uint32_t)diff;
        }
        r.trim();
        return r;
    }

    static BigUInt mul(const BigUInt& a, const BigUInt& b) {
        if (a.is_zero() || b.is_zero()) return BigUInt();
        BigUInt r;
        r.d.assign(a.d.size() + b.d.size(), 0);
        for (size_t i = 0; i < a.d.size(); i++) {
            uint64_t carry = 0;
            for (size_t j = 0; j < b.d.size(); j++) {
                uint64_t cur = (uint64_t)a.d[i] * b.d[j] + r.d[i + j] + carry;
                r.d[i + j] = (uint32_t)cur;
                carry = cur >> 32;
            }
            size_t k = i + b.d.size();
            while (carry) {
                uint64_t cur = (uint64_t)r.d[k] + carry;
                r.d[k] = (uint32_t)cur;
                carry = cur >> 32;
                k++;
            }
        }
        r.trim();
        return r;
    }

    static BigUInt shift_left_1_and_set(const BigUInt& a, bool bit) {
        BigUInt r;
        r.d.resize(a.d.size() + 1, 0);
        uint32_t carry = bit ? 1 : 0;
        for (size_t i = 0; i < a.d.size(); i++) {
            uint32_t next_carry = a.d[i] >> 31;
            r.d[i] = (a.d[i] << 1) | carry;
            carry = next_carry;
        }
        r.d[a.d.size()] = carry;
        r.trim();
        return r;
    }

    // Fast shift left by k bits
    static BigUInt shl(const BigUInt& a, size_t k) {
        if (a.is_zero() || k == 0) return a;
        size_t ws = k / 32;
        size_t bs = k % 32;
        BigUInt r;
        r.d.assign(a.d.size() + ws + 1, 0);
        uint32_t carry = 0;
        for (size_t i = 0; i < a.d.size(); i++) {
            if (bs == 0) {
                r.d[i + ws] = a.d[i];
            } else {
                r.d[i + ws] = (a.d[i] << bs) | carry;
                carry = a.d[i] >> (32 - bs);
            }
        }
        if (bs != 0) r.d[a.d.size() + ws] = carry;
        r.trim();
        return r;
    }

    static BigUInt shr(const BigUInt& a, size_t k) {
        if (a.is_zero() || k == 0) return a;
        size_t ws = k / 32;
        size_t bs = k % 32;
        if (ws >= a.d.size()) return BigUInt();
        BigUInt r;
        r.d.assign(a.d.size() - ws, 0);
        for (size_t i = 0; i < r.d.size(); i++) {
            if (bs == 0) {
                r.d[i] = a.d[i + ws];
            } else {
                uint32_t lo = a.d[i + ws] >> bs;
                uint32_t hi = (i + ws + 1 < a.d.size()) ? (a.d[i + ws + 1] << (32 - bs)) : 0;
                r.d[i] = lo | hi;
            }
        }
        r.trim();
        return r;
    }

    static BigUInt mod(const BigUInt& a, const BigUInt& m) {
        if (m.is_zero() || a < m) return a;
        // Shift-subtract binary long division for simplicity and zero bug risk
        BigUInt rem = a;
        size_t m_bits = m.bit_length();
        while (rem >= m) {
            size_t r_bits = rem.bit_length();
            size_t shift = r_bits - m_bits;
            BigUInt shifted = shl(m, shift);
            if (shifted > rem) {
                shift--;
                shifted = shl(m, shift);
            }
            rem = sub(rem, shifted);
        }
        return rem;
    }

    static BigUInt mod_add(const BigUInt& a, const BigUInt& b, const BigUInt& m) {
        BigUInt s = add(a, b);
        if (s >= m) s = sub(s, m);
        return s;
    }

    static BigUInt mod_sub(const BigUInt& a, const BigUInt& b, const BigUInt& m) {
        if (a >= b) return sub(a, b);
        return sub(add(a, m), b);
    }

    static BigUInt mod_mul(const BigUInt& a, const BigUInt& b, const BigUInt& m) {
        return mod(mul(a, b), m);
    }

    static BigUInt mod_pow(const BigUInt& base, const BigUInt& exp, const BigUInt& m) {
        if (m.is_one()) return BigUInt();
        BigUInt res(1);
        BigUInt b = mod(base, m);
        size_t bits = exp.bit_length();
        for (size_t i = 0; i < bits; i++) {
            if (exp.get_bit(i)) res = mod_mul(res, b, m);
            if (i + 1 < bits) b = mod_mul(b, b, m);
        }
        return res;
    }

    // Modular inverse for prime m via Fermat's Little Theorem: a^(m-2) mod m
    static BigUInt mod_inv_prime(const BigUInt& a, const BigUInt& p) {
        if (a.is_zero()) return BigUInt();
        return mod_pow(a, sub(p, BigUInt(2)), p);
    }

    // Uniform random scalar in [1, n-1]
    static BigUInt random_scalar(const BigUInt& n) {
        size_t bytes = (n.bit_length() + 7) / 8;
        std::vector<uint8_t> buf(bytes, 0);
        for (int attempt = 0; attempt < 128; attempt++) {
            if (SecRandomCopyBytes(kSecRandomDefault, buf.size(), buf.data()) != errSecSuccess) {
                continue;
            }
            // Mask top unused bits to improve acceptance probability
            size_t extra_bits = bytes * 8 - n.bit_length();
            if (extra_bits > 0) {
                buf[0] &= (uint8_t)(0xFF >> extra_bits);
            }
            BigUInt r = from_be_bytes(buf);
            if (!r.is_zero() && r < n) return r;
        }
        return BigUInt(1);
    }
};

struct CurveParams {
    int id;
    int field_bytes;
    BigUInt p, a, b, gx, gy, n;
};

static bool get_curve_params(int curve_id, CurveParams& out) {
    switch (curve_id) {
        case DP_NIST_P256:
            out.id = curve_id; out.field_bytes = 32;
            out.p  = BigUInt::from_hex("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF");
            out.a  = BigUInt::from_hex("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC");
            out.b  = BigUInt::from_hex("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B");
            out.gx = BigUInt::from_hex("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296");
            out.gy = BigUInt::from_hex("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5");
            out.n  = BigUInt::from_hex("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");
            return true;
        case DP_BRAINPOOL_P256R1:
            out.id = curve_id; out.field_bytes = 32;
            out.p  = BigUInt::from_hex("A9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D1F6E5377");
            out.a  = BigUInt::from_hex("7D5A0975FC2C3057EEF67530417AFFE7FB8055C126DC5C6CE94A4B44F330B5D9");
            out.b  = BigUInt::from_hex("26DC5C6CE94A4B44F330B5D9BBD77CBF958416295CF7E1CE6BCCDC18FF8C07B6");
            out.gx = BigUInt::from_hex("8BD2AEB9CB7E57CB2C4B482FFC81B7AFB9DE27E1E3BD23C23A4453BD9ACE3262");
            out.gy = BigUInt::from_hex("547EF835C3DAC4FD97F8461A14611DC9C27745132DED8E545C1D54C72F046997");
            out.n  = BigUInt::from_hex("A9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7");
            return true;
        case DP_NIST_P384:
            out.id = curve_id; out.field_bytes = 48;
            out.p  = BigUInt::from_hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF");
            out.a  = BigUInt::from_hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC");
            out.b  = BigUInt::from_hex("B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF");
            out.gx = BigUInt::from_hex("AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7");
            out.gy = BigUInt::from_hex("3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F");
            out.n  = BigUInt::from_hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973");
            return true;
        case DP_BRAINPOOL_P320R1:
            out.id = curve_id; out.field_bytes = 40;
            out.p  = BigUInt::from_hex("D35E472036BC4FB7E13C785ED201E065F98FCFA6F6F40DEF4F92B9EC7893EC28FCD412B1F1B32E27");
            out.a  = BigUInt::from_hex("3EE30B568FBAB0F883CCEBD46D3F3BB8A2A73513F5EB79DA66190EB085FFA9F492F375A97D860EB4");
            out.b  = BigUInt::from_hex("520883949DFDBC42D3AD198640688A6FE13F41349554B49ACC31DCCD884539816F5EB4AC8FB1F1A6");
            out.gx = BigUInt::from_hex("43BD7E9AFB53D8B85289BCC48EE5BFE6F20137D10A087EB6E7871E2A10A599C710AF8D0D39E20611");
            out.gy = BigUInt::from_hex("14FDD05545EC1CC8AB4093247F77275E0743FFED117182EAA9C77877AAAC6AC7D35245D1692E8EE1");
            out.n  = BigUInt::from_hex("D35E472036BC4FB7E13C785ED201E065F98FCFA5B68F12A32D482EC7EE8658E98691555B44C59311");
            return true;
        case DP_BRAINPOOL_P384R1:
            out.id = curve_id; out.field_bytes = 48;
            out.p  = BigUInt::from_hex("8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B412B1DA197FB71123ACD3A729901D1A71874700133107EC53");
            out.a  = BigUInt::from_hex("7BC382C63D8C150C3C72080ACE05AFA0C2BEA28E4FB22787139165EFBA91F90F8AA5814A503AD4EB04A8C7DD22CE2826");
            out.b  = BigUInt::from_hex("04A8C7DD22CE28268B39B55416F0447C2FB77DE107DCD2A62E880EA53EEB62D57CB4390295DBC9943AB78696FA504C11");
            out.gx = BigUInt::from_hex("1D1C64F068CF45FFA2A63A81B7C13F6B8847A3E77EF14FE3DB7FCAFE0CBD10E8E826E03436D646AAEF87B2E247D4AF1E");
            out.gy = BigUInt::from_hex("8ABE1D7520F9C2A45CB1EB8E95CFD55262B70B29FEEC5864E19C054FF99129280E4646217791811142820341263C5315");
            out.n  = BigUInt::from_hex("8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B31F166E6CAC0425A7CF3AB6AF6B7FC3103B883202E9046565");
            return true;
        case DP_NIST_P521:
            out.id = curve_id; out.field_bytes = 66;
            out.p  = BigUInt::from_hex("01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");
            out.a  = BigUInt::from_hex("01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC");
            out.b  = BigUInt::from_hex("0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00");
            out.gx = BigUInt::from_hex("00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66");
            out.gy = BigUInt::from_hex("011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650");
            out.n  = BigUInt::from_hex("01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409");
            return true;
        case DP_BRAINPOOL_P512R1:
            out.id = curve_id; out.field_bytes = 64;
            out.p  = BigUInt::from_hex("AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA703308717D4D9B009BC66842AECDA12AE6A380E62881FF2F2D82C68528AA6056583A48F3");
            out.a  = BigUInt::from_hex("7830A3318B603B89E2327145AC234CC594CBDD8D3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CA");
            out.b  = BigUInt::from_hex("3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CADC083E67984050B75EBAE5DD2809BD638016F723");
            out.gx = BigUInt::from_hex("81AEE4BDD82ED9645A21322E9C4C6A9385ED9F70B5D916C1B43B62EEF4D0098EFF3B1F78E2D0D48D50D1687B93B97D5F7C6D5047406A5E688B352209BCB9F822");
            out.gy = BigUInt::from_hex("7DDE385D566332ECC0EABFA9CF7822FDF209F70024A57B1AA000C55B881F8111B2DCDE494A5F485E5BCA4BD88A2763AED1CA2B2FA8F0540678CD1E0F3AD80892");
            out.n  = BigUInt::from_hex("AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA70330870553E5C414CA92619418661197FAC10471DB1D381085DDADDB58796829CA90069");
            return true;
        default:
            return false;
    }
}

struct AffinePoint {
    BigUInt x, y;
    bool inf = true;
};

struct JacobianPoint {
    BigUInt x, y, z;
    bool is_inf() const { return z.is_zero(); }
};

static JacobianPoint to_jacobian(const AffinePoint& p) {
    if (p.inf) return {BigUInt(), BigUInt(), BigUInt()};
    return {p.x, p.y, BigUInt(1)};
}

static AffinePoint to_affine(const JacobianPoint& pt, const CurveParams& c) {
    if (pt.is_inf()) return {BigUInt(), BigUInt(), true};
    BigUInt zinv = BigUInt::mod_inv_prime(pt.z, c.p);
    BigUInt zinv2 = BigUInt::mod_mul(zinv, zinv, c.p);
    BigUInt zinv3 = BigUInt::mod_mul(zinv2, zinv, c.p);
    return {
        BigUInt::mod_mul(pt.x, zinv2, c.p),
        BigUInt::mod_mul(pt.y, zinv3, c.p),
        false
    };
}

static bool is_on_curve(const AffinePoint& pt, const CurveParams& c) {
    if (pt.inf) return false;
    if (pt.x >= c.p || pt.y >= c.p) return false;
    // y^2 == x^3 + a*x + b (mod p)
    BigUInt lhs = BigUInt::mod_mul(pt.y, pt.y, c.p);
    BigUInt x2 = BigUInt::mod_mul(pt.x, pt.x, c.p);
    BigUInt x3 = BigUInt::mod_mul(x2, pt.x, c.p);
    BigUInt ax = BigUInt::mod_mul(c.a, pt.x, c.p);
    BigUInt rhs = BigUInt::mod_add(BigUInt::mod_add(x3, ax, c.p), c.b, c.p);
    return lhs == rhs;
}

static JacobianPoint point_double(const JacobianPoint& pt, const CurveParams& c) {
    if (pt.is_inf() || pt.y.is_zero()) return {BigUInt(), BigUInt(), BigUInt()};
    const BigUInt& p = c.p;
    BigUInt xx = BigUInt::mod_mul(pt.x, pt.x, p);
    BigUInt yy = BigUInt::mod_mul(pt.y, pt.y, p);
    BigUInt yyyy = BigUInt::mod_mul(yy, yy, p);
    BigUInt zz = BigUInt::mod_mul(pt.z, pt.z, p);
    BigUInt zzzz = BigUInt::mod_mul(zz, zz, p);

    // S = 4*X*Y^2
    BigUInt s = BigUInt::mod_mul(pt.x, yy, p);
    s = BigUInt::mod_add(s, s, p);
    s = BigUInt::mod_add(s, s, p);

    // M = 3*X^2 + a*Z^4
    BigUInt m = BigUInt::mod_add(BigUInt::mod_add(xx, xx, p), xx, p);
    m = BigUInt::mod_add(m, BigUInt::mod_mul(c.a, zzzz, p), p);

    // X3 = M^2 - 2*S
    BigUInt x3 = BigUInt::mod_sub(BigUInt::mod_mul(m, m, p), BigUInt::mod_add(s, s, p), p);
    // Y3 = M*(S - X3) - 8*Y^4
    BigUInt y4_8 = BigUInt::mod_add(yyyy, yyyy, p);
    y4_8 = BigUInt::mod_add(y4_8, y4_8, p);
    y4_8 = BigUInt::mod_add(y4_8, y4_8, p);
    BigUInt y3 = BigUInt::mod_sub(BigUInt::mod_mul(m, BigUInt::mod_sub(s, x3, p), p), y4_8, p);
    // Z3 = 2*Y*Z
    BigUInt z3 = BigUInt::mod_mul(pt.y, pt.z, p);
    z3 = BigUInt::mod_add(z3, z3, p);
    return {x3, y3, z3};
}

static JacobianPoint point_add(const JacobianPoint& p1, const JacobianPoint& p2, const CurveParams& c) {
    if (p1.is_inf()) return p2;
    if (p2.is_inf()) return p1;
    const BigUInt& p = c.p;

    BigUInt z1z1 = BigUInt::mod_mul(p1.z, p1.z, p);
    BigUInt z2z2 = BigUInt::mod_mul(p2.z, p2.z, p);
    BigUInt u1 = BigUInt::mod_mul(p1.x, z2z2, p);
    BigUInt u2 = BigUInt::mod_mul(p2.x, z1z1, p);
    BigUInt s1 = BigUInt::mod_mul(p1.y, BigUInt::mod_mul(p2.z, z2z2, p), p);
    BigUInt s2 = BigUInt::mod_mul(p2.y, BigUInt::mod_mul(p1.z, z1z1, p), p);

    if (u1 == u2) {
        if (s1 != s2) return {BigUInt(), BigUInt(), BigUInt()};
        return point_double(p1, c);
    }

    BigUInt h = BigUInt::mod_sub(u2, u1, p);
    BigUInt hh = BigUInt::mod_mul(h, h, p);
    BigUInt hhh = BigUInt::mod_mul(h, hh, p);
    BigUInt r = BigUInt::mod_sub(s2, s1, p);
    BigUInt v = BigUInt::mod_mul(u1, hh, p);

    BigUInt x3 = BigUInt::mod_sub(
        BigUInt::mod_sub(BigUInt::mod_mul(r, r, p), hhh, p),
        BigUInt::mod_add(v, v, p),
        p
    );
    BigUInt y3 = BigUInt::mod_sub(
        BigUInt::mod_mul(r, BigUInt::mod_sub(v, x3, p), p),
        BigUInt::mod_mul(s1, hhh, p),
        p
    );
    BigUInt z3 = BigUInt::mod_mul(BigUInt::mod_mul(p1.z, p2.z, p), h, p);
    return {x3, y3, z3};
}

static JacobianPoint scalar_mul(const AffinePoint& base, const BigUInt& k, const CurveParams& c) {
    if (base.inf || k.is_zero()) return {BigUInt(), BigUInt(), BigUInt()};
    JacobianPoint res{BigUInt(), BigUInt(), BigUInt()};
    JacobianPoint addend = to_jacobian(base);
    size_t bits = k.bit_length();
    for (size_t i = 0; i < bits; i++) {
        if (k.get_bit(i)) res = point_add(res, addend, c);
        if (i + 1 < bits) addend = point_double(addend, c);
    }
    return res;
}

static bool decode_uncompressed_point(const std::vector<uint8_t>& buf, const CurveParams& c, AffinePoint& out) {
    size_t flen = (size_t)c.field_bytes;
    if (buf.size() != 1 + 2 * flen || buf[0] != 0x04) return false;
    out.x = BigUInt::from_be_bytes(buf.data() + 1, flen);
    out.y = BigUInt::from_be_bytes(buf.data() + 1 + flen, flen);
    out.inf = false;
    return is_on_curve(out, c);
}

static std::vector<uint8_t> encode_uncompressed_point(const AffinePoint& pt, const CurveParams& c) {
    std::vector<uint8_t> out;
    out.reserve(1 + 2 * c.field_bytes);
    out.push_back(0x04);
    auto xb = pt.x.to_be_bytes((size_t)c.field_bytes);
    auto yb = pt.y.to_be_bytes((size_t)c.field_bytes);
    out.insert(out.end(), xb.begin(), xb.end());
    out.insert(out.end(), yb.begin(), yb.end());
    return out;
}

// RFC 5114 / ICAO 9303 MODP DH groups (1024-bit and 2048-bit with 160/224-bit subgroups)
static bool get_dh_params(int group_id, BigUInt& out_p, BigUInt& out_g, BigUInt& out_q) {
    if (group_id == DP_MODP_1024) {
        out_p = BigUInt::from_hex(
            "B10B8F96A080E01DDE92DE5EAE5D54EC52C99FBCFB06A3C6"
            "9A6A9DCA52D23B616073E28675A23D189838EF1E2EE652C0"
            "13ECB4AEA906112324975C3CD49B83BFACCBDD7D90C4BD70"
            "98488E9C219A73724EFFD6FAE5644738FAA31A4FF55BCCC0"
            "A151AF5F0DC8B4BD45BF37DF365C1A65E68CFDA76D4DA708"
            "DF1FB2BC2E4A4371");
        out_g = BigUInt::from_hex(
            "A4D1CBD5C3FD34126765A442EFB99905F8104DD258AC507F"
            "D6406CFF14266D31266FEA1E5C41564B777E690F5504F213"
            "160217B4B01B886A5E91547F9E2749F4D7FBD7D3B9A92EE1"
            "909D0D2263F80A76A6A24C087A091F531DBF0A0169B6A28A"
            "D662A4D18E73AFA32D779D5918D08BC8858F4DCEF97C2A24"
            "855E6EEB22B3B2E5");
        out_q = BigUInt::from_hex("F518AA8781A8DF278ABA4E7D64B7CB9D49462353");
        return true;
    } else if (group_id == DP_MODP_2048) {
        out_p = BigUInt::from_hex(
            "AD107E1E9123A9D0D660FAA79559C51FA20D64E5683B9FD1"
            "B54B1597B61D0A75E6FA141DF95A56DBAF9A3C407BA1DF15"
            "EB3D688A309C180E1DE6B85A1274A0A66D3F8152AD6AC212"
            "9037C9EDEFDA4DF8D91E8FEF55B7394B7AD5B7D0B6C12207"
            "C9F98D11ED34DBF6C6BA0B2C8BBC27BE6A00E0A0B9C49708"
            "B3BF8A317091883681286130BC8985DB1602E714415D9330"
            "278273C7DE31EFDC7310F7121FD5A07415987D9ADC0A486D"
            "CDF93ACC44328387315D75E198C641A480CD86A1B9E587E8"
            "BE60E69CC928B2B9C52172E413042E9B23F10B0E16E79763"
            "C9B53DCF4BA80A29E3FB73C16B8E75B97EF363E2FFA31F71"
            "CF9DE5384E71B81C0AC4DFFE0C10E64F");
        out_g = BigUInt::from_hex(
            "AC4032EF4F2D9AE39DF30B5C8FFDAC506CDEBE7B89998CAF"
            "74866A08CFE4FFE3A6824A4E10B9A6F0DD921F01A70C4AFA"
            "AB739D7700C29F52C57DB17C620A8652BE5E9001A8D66AD7"
            "C17669101999024AF4D027275AC1348BB8A762D0521BC98A"
            "E247150422EA1ED409939D54DA7460CDB5F6C6B250717CBE"
            "F180EB34118E98D119529A45D6F834566E3025E316A330EF"
            "BB77A86F0C1AB15B051AE3D428C8F8ACB70A8137150B8EEB"
            "10E183EDD19963DDD9E263E4770589EF6AA21E7F5F2FF381"
            "B539CCE3409D13CD566AFBB48D6C019181E1BCFE94B30269"
            "EDFE72FE9B6AA4BD7B5A0F1C71CFFF4C19C418E1F6EC0179"
            "81BC087F2A7065B384B890D3191F2BFA");
        out_q = BigUInt::from_hex("801C0D34C58D93FE997177101F80535A4738CEBCBF389A99B36371EB");
        return true;
    }
    return false;
}

} // namespace

int ECMath::curve_field_bytes(int curve_id) {
    CurveParams c;
    return get_curve_params(curve_id, c) ? c.field_bytes : 0;
}

int ECMath::match_curve_id(const std::vector<uint8_t>& p_bytes,
                           const std::vector<uint8_t>& n_bytes) {
    BigUInt p = BigUInt::from_be_bytes(p_bytes);
    BigUInt n = BigUInt::from_be_bytes(n_bytes);
    int ids[] = {
        DP_NIST_P256, DP_BRAINPOOL_P256R1,
        DP_BRAINPOOL_P320R1,
        DP_NIST_P384, DP_BRAINPOOL_P384R1,
        DP_BRAINPOOL_P512R1, DP_NIST_P521
    };
    for (int id : ids) {
        CurveParams c;
        if (get_curve_params(id, c) && c.p == p && c.n == n) {
            return id;
        }
    }
    return 0;
}

bool ECMath::verify_curve_params(int curve_id) {
    CurveParams c;
    if (!get_curve_params(curve_id, c)) return false;
    AffinePoint g{c.gx, c.gy, false};
    if (!is_on_curve(g, c)) return false;
    JacobianPoint ng = scalar_mul(g, c.n, c);
    return ng.is_inf();
}

bool ECMath::ecdh_generate_keypair(int curve_id,
                                   std::vector<uint8_t>& out_priv,
                                   std::vector<uint8_t>& out_pub_uncompressed) {
    CurveParams c;
    if (!get_curve_params(curve_id, c)) return false;
    BigUInt sk = BigUInt::random_scalar(c.n);
    AffinePoint g{c.gx, c.gy, false};
    AffinePoint pk = to_affine(scalar_mul(g, sk, c), c);
    if (pk.inf) return false;
    out_priv = sk.to_be_bytes((size_t)c.field_bytes);
    out_pub_uncompressed = encode_uncompressed_point(pk, c);
    return true;
}

bool ECMath::pace_ecdh_gm_step2(int curve_id,
                                const std::vector<uint8_t>& nonce_s,
                                const std::vector<uint8_t>& sk_map_bytes,
                                const std::vector<uint8_t>& pk_picc_map_uncompressed,
                                std::vector<uint8_t>& out_sk_eph,
                                std::vector<uint8_t>& out_pk_pcd_eph_uncompressed) {
    CurveParams c;
    if (!get_curve_params(curve_id, c)) return false;

    AffinePoint pk_picc_map;
    if (!decode_uncompressed_point(pk_picc_map_uncompressed, c, pk_picc_map)) return false;

    BigUInt s = BigUInt::mod(BigUInt::from_be_bytes(nonce_s), c.n);
    BigUInt sk_map = BigUInt::from_be_bytes(sk_map_bytes);
    if (sk_map.is_zero() || sk_map >= c.n) return false;

    // H = sk_map * PK_picc_map
    JacobianPoint H = scalar_mul(pk_picc_map, sk_map, c);
    // G' = s * G + H
    AffinePoint g{c.gx, c.gy, false};
    JacobianPoint sG = scalar_mul(g, s, c);
    AffinePoint g_mapped = to_affine(point_add(sG, H, c), c);
    if (g_mapped.inf || !is_on_curve(g_mapped, c)) return false;

    // Ephemeral keypair on mapped generator G'
    BigUInt sk_eph = BigUInt::random_scalar(c.n);
    AffinePoint pk_eph = to_affine(scalar_mul(g_mapped, sk_eph, c), c);
    if (pk_eph.inf) return false;

    out_sk_eph = sk_eph.to_be_bytes((size_t)c.field_bytes);
    out_pk_pcd_eph_uncompressed = encode_uncompressed_point(pk_eph, c);
    return true;
}

bool ECMath::pace_ecdh_compute_secret(int curve_id,
                                      const std::vector<uint8_t>& sk_eph_bytes,
                                      const std::vector<uint8_t>& pk_picc_eph_uncompressed,
                                      std::vector<uint8_t>& out_secret_x) {
    CurveParams c;
    if (!get_curve_params(curve_id, c)) return false;

    AffinePoint pk_picc_eph;
    if (!decode_uncompressed_point(pk_picc_eph_uncompressed, c, pk_picc_eph)) return false;

    BigUInt sk_eph = BigUInt::from_be_bytes(sk_eph_bytes);
    if (sk_eph.is_zero() || sk_eph >= c.n) return false;

    AffinePoint shared = to_affine(scalar_mul(pk_picc_eph, sk_eph, c), c);
    if (shared.inf) return false;

    out_secret_x = shared.x.to_be_bytes((size_t)c.field_bytes);
    return true;
}

bool ECMath::dh_generate_keypair(int group_id,
                                 std::vector<uint8_t>& out_priv,
                                 std::vector<uint8_t>& out_pub) {
    BigUInt p, g, q;
    if (!get_dh_params(group_id, p, g, q)) return false;
    BigUInt sk = BigUInt::random_scalar(q);
    BigUInt pk = BigUInt::mod_pow(g, sk, p);
    size_t p_bytes = (p.bit_length() + 7) / 8;
    out_priv = sk.to_be_bytes((q.bit_length() + 7) / 8);
    out_pub = pk.to_be_bytes(p_bytes);
    return true;
}

bool ECMath::pace_dh_gm_step2(int group_id,
                              const std::vector<uint8_t>& nonce_s,
                              const std::vector<uint8_t>& sk_map_bytes,
                              const std::vector<uint8_t>& pk_picc_map_bytes,
                              std::vector<uint8_t>& out_sk_eph,
                              std::vector<uint8_t>& out_pk_pcd_eph) {
    BigUInt p, g, q;
    if (!get_dh_params(group_id, p, g, q)) return false;
    BigUInt s = BigUInt::from_be_bytes(nonce_s);
    BigUInt sk_map = BigUInt::from_be_bytes(sk_map_bytes);
    BigUInt pk_picc = BigUInt::from_be_bytes(pk_picc_map_bytes);
    if (pk_picc <= BigUInt(1) || pk_picc >= BigUInt::sub(p, BigUInt(1))) return false;

    BigUInt h = BigUInt::mod_pow(pk_picc, sk_map, p);
    BigUInt gs = BigUInt::mod_pow(g, s, p);
    BigUInt g_mapped = BigUInt::mod_mul(gs, h, p);

    BigUInt sk_eph = BigUInt::random_scalar(q);
    BigUInt pk_eph = BigUInt::mod_pow(g_mapped, sk_eph, p);
    size_t p_bytes = (p.bit_length() + 7) / 8;
    out_sk_eph = sk_eph.to_be_bytes((q.bit_length() + 7) / 8);
    out_pk_pcd_eph = pk_eph.to_be_bytes(p_bytes);
    return true;
}

bool ECMath::pace_dh_compute_secret(int group_id,
                                    const std::vector<uint8_t>& sk_eph_bytes,
                                    const std::vector<uint8_t>& pk_picc_eph_bytes,
                                    std::vector<uint8_t>& out_secret) {
    BigUInt p, g, q;
    if (!get_dh_params(group_id, p, g, q)) return false;
    BigUInt sk_eph = BigUInt::from_be_bytes(sk_eph_bytes);
    BigUInt pk_picc = BigUInt::from_be_bytes(pk_picc_eph_bytes);
    if (pk_picc <= BigUInt(1) || pk_picc >= BigUInt::sub(p, BigUInt(1))) return false;
    BigUInt secret = BigUInt::mod_pow(pk_picc, sk_eph, p);
    size_t p_bytes = (p.bit_length() + 7) / 8;
    out_secret = secret.to_be_bytes(p_bytes);
    return true;
}

bool ECMath::mod_pow(const std::vector<uint8_t>& base_bytes,
                     const std::vector<uint8_t>& exp_bytes,
                     const std::vector<uint8_t>& mod_bytes,
                     std::vector<uint8_t>& out) {
    BigUInt m = BigUInt::from_be_bytes(mod_bytes);
    if (m.is_zero() || m.is_one()) return false;
    BigUInt b = BigUInt::from_be_bytes(base_bytes);
    BigUInt e = BigUInt::from_be_bytes(exp_bytes);
    BigUInt res = BigUInt::mod_pow(b, e, m);
    out = res.to_be_bytes(mod_bytes.size());
    return true;
}

bool ECMath::ecdsa_verify_digest(int curve_id,
                                 const std::vector<uint8_t>& pub_uncompressed,
                                 const std::vector<uint8_t>& digest,
                                 const std::vector<uint8_t>& sig_r,
                                 const std::vector<uint8_t>& sig_s) {
    CurveParams c;
    if (!get_curve_params(curve_id, c)) return false;

    AffinePoint q;
    if (!decode_uncompressed_point(pub_uncompressed, c, q)) return false;

    BigUInt r = BigUInt::from_be_bytes(sig_r);
    BigUInt s = BigUInt::from_be_bytes(sig_s);
    if (r.is_zero() || r >= c.n || s.is_zero() || s >= c.n) return false;

    // Truncate digest to bit length of n if digest is longer (FIPS 186-4 / X9.62)
    BigUInt z = BigUInt::from_be_bytes(digest);
    size_t n_bits = c.n.bit_length();
    size_t d_bits = digest.size() * 8;
    if (d_bits > n_bits) {
        z = BigUInt::shr(z, d_bits - n_bits);
    }

    BigUInt w = BigUInt::mod_inv_prime(s, c.n);
    BigUInt u1 = BigUInt::mod_mul(z, w, c.n);
    BigUInt u2 = BigUInt::mod_mul(r, w, c.n);

    AffinePoint g{c.gx, c.gy, false};
    JacobianPoint pt = point_add(scalar_mul(g, u1, c), scalar_mul(q, u2, c), c);
    if (pt.is_inf()) return false;
    AffinePoint aff = to_affine(pt, c);
    return BigUInt::mod(aff.x, c.n) == r;
}
