// SPDX-License-Identifier: GPL-3.0-or-later

#include "pacga.h"

#include <bit>
#include <cstring>
#include <initializer_list>

namespace idroid::pacga {
namespace {

// SipHash's initial state words ("somepseudorandomlygeneratedbytes").
constexpr uint64_t kInit[4] = {0x736f6d6570736575ull, 0x646f72616e646f6dull,
                               0x6c7967656e657261ull, 0x7465646279746573ull};
// The length word of a 16-byte message.
constexpr uint64_t kLength = uint64_t{16} << 56;

// ---- A64 encodings (Arm ARM, C6) ---------------------------------------------------------
constexpr uint32_t kSp = 31, kZr = 31, kLr = 30;

uint32_t add(uint32_t d, uint32_t n, uint32_t m) { return 0x8b000000u | m << 16 | n << 5 | d; }
// EOR Xd, Xn, Xm, ROR #r
uint32_t eor_ror(uint32_t d, uint32_t n, uint32_t m, uint32_t r) {
  return 0xca000000u | 3u << 22 | m << 16 | r << 10 | n << 5 | d;
}
uint32_t eor(uint32_t d, uint32_t n, uint32_t m) { return 0xca000000u | m << 16 | n << 5 | d; }
// ROR Xd, Xn, #r (EXTR Xd, Xn, Xn, #r)
uint32_t ror(uint32_t d, uint32_t n, uint32_t r) { return 0x93c00000u | n << 16 | r << 10 | n << 5 | d; }
// Logical immediates: N:immr:imms of the bitmask.
uint32_t eor_imm(uint32_t d, uint32_t n, uint32_t nrs) { return 0xd2000000u | nrs << 10 | n << 5 | d; }
uint32_t and_imm(uint32_t d, uint32_t n, uint32_t nrs) { return 0x92000000u | nrs << 10 | n << 5 | d; }
constexpr uint32_t kImm0xff = 1u << 12 | 0u << 6 | 7u;             // N=1 immr=0 imms=7
constexpr uint32_t kImmHigh32 = 1u << 12 | 32u << 6 | 31u;         // N=1 immr=32 imms=31
uint32_t movz(uint32_t d, uint32_t imm16, uint32_t hw) { return 0xd2800000u | hw << 21 | imm16 << 5 | d; }
uint32_t mov(uint32_t d, uint32_t m) { return 0xaa0003e0u | m << 16 | d; }  // ORR Xd, XZR, Xm
uint32_t ldr_literal(uint32_t t, int64_t delta) {
  return 0x58000000u | (static_cast<uint32_t>(delta / 4) & 0x7ffffu) << 5 | t;
}
uint32_t ldp(uint32_t t, uint32_t t2, uint32_t n, uint32_t off) {
  return 0xa9400000u | (off / 8) << 15 | t2 << 10 | n << 5 | t;
}
uint32_t stp(uint32_t t, uint32_t t2, uint32_t n, uint32_t off) {
  return 0xa9000000u | (off / 8) << 15 | t2 << 10 | n << 5 | t;
}
uint32_t ldr(uint32_t t, uint32_t n, uint32_t off) { return 0xf9400000u | (off / 8) << 10 | n << 5 | t; }
uint32_t str(uint32_t t, uint32_t n, uint32_t off) { return 0xf9000000u | (off / 8) << 10 | n << 5 | t; }
uint32_t add_imm(uint32_t d, uint32_t n, uint32_t imm) { return 0x91000000u | imm << 10 | n << 5 | d; }
uint32_t sub_imm(uint32_t d, uint32_t n, uint32_t imm) { return 0xd1000000u | imm << 10 | n << 5 | d; }
constexpr uint32_t kRet = 0xd65f03c0u;

bool encode_branch(uint32_t op, uint64_t from, uint64_t to, uint32_t* out) {
  const int64_t delta = static_cast<int64_t>(to - from);
  if (delta & 3) return false;
  const int64_t words = delta / 4;
  if (words < -(int64_t{1} << 25) || words >= (int64_t{1} << 25)) return false;
  *out = op | (static_cast<uint32_t>(words) & 0x03ffffffu);
  return true;
}

// The registers a stub saves, and where: the routine's x0-x7 and the link register.
constexpr uint32_t kFrame = 128 + 80;  // the red zone, then the saved registers (16-aligned)
int saved_slot(uint32_t reg) {
  if (reg <= 7) return static_cast<int>(reg * 8);
  if (reg == kLr) return 64;
  return -1;
}

}  // namespace

uint64_t code(const uint64_t key[2], uint64_t pointer, uint64_t modifier) {
  const uint64_t k0 = key[0], k1 = key[1];
  uint64_t v0 = kInit[0] ^ k0, v1 = kInit[1] ^ k1, v2 = kInit[2] ^ k0, v3 = kInit[3] ^ k1;
  const auto round = [&] {
    v0 += v1;
    v1 = std::rotl(v1, 13) ^ v0;
    v0 = std::rotl(v0, 32);
    v2 += v3;
    v3 = std::rotl(v3, 16) ^ v2;
    v0 += v3;
    v3 = std::rotl(v3, 21) ^ v0;
    v2 += v1;
    v1 = std::rotl(v1, 17) ^ v2;
    v2 = std::rotl(v2, 32);
  };
  for (const uint64_t word : {pointer, modifier, kLength}) {
    v3 ^= word;
    round();
    round();
    v0 ^= word;
  }
  v2 ^= 0xff;
  for (unsigned i = 0; i < 4; ++i) round();
  return (v0 ^ v1 ^ v2 ^ v3) & 0xffffffff00000000ull;
}

bool encode_b(uint64_t from, uint64_t to, uint32_t* out) { return encode_branch(0x14000000u, from, to, out); }

size_t emit_routine(uint8_t* out, const uint64_t* key) {
  const uint64_t key_at = reinterpret_cast<uint64_t>(key);
  memcpy(out, &key_at, 8);
  memcpy(out + 8, kInit, sizeof kInit);
  constexpr size_t kWords = 6 + 4 + 1 + 3 * (2 + 2 * 10) + 1 + 4 * 10 + 5;
  static_assert(kRoutineEntry + 4 * kWords <= kRoutineBytes);
  uint32_t w[kWords];
  size_t n = 0;
  const auto at = [&] { return static_cast<int64_t>(kRoutineEntry + n * 4); };
  // v0..v3 in x2..x5, the key in x6/x7, the words in x0, x1 and x6.
  w[n] = ldr_literal(6, 0 - at()), ++n;
  w[n++] = ldp(6, 7, 6, 0);
  for (uint32_t i = 0; i < 4; ++i) w[n] = ldr_literal(2 + i, 8 + 8 * i - at()), ++n;
  w[n++] = eor(2, 2, 6);
  w[n++] = eor(3, 3, 7);
  w[n++] = eor(4, 4, 6);
  w[n++] = eor(5, 5, 7);
  const auto round = [&] {
    w[n++] = add(2, 2, 3);           // v0 += v1
    w[n++] = eor_ror(3, 2, 3, 51);   // v1 = rotl(v1, 13) ^ v0
    w[n++] = ror(2, 2, 32);          // v0 = rotl(v0, 32)
    w[n++] = add(4, 4, 5);           // v2 += v3
    w[n++] = eor_ror(5, 4, 5, 48);   // v3 = rotl(v3, 16) ^ v2
    w[n++] = add(2, 2, 5);           // v0 += v3
    w[n++] = eor_ror(5, 2, 5, 43);   // v3 = rotl(v3, 21) ^ v0
    w[n++] = add(4, 4, 3);           // v2 += v1
    w[n++] = eor_ror(3, 4, 3, 47);   // v1 = rotl(v1, 17) ^ v2
    w[n++] = ror(4, 4, 32);          // v2 = rotl(v2, 32)
  };
  w[n++] = movz(6, static_cast<uint32_t>(kLength >> 48), 3);
  for (const uint32_t word : {0u, 1u, 6u}) {
    w[n++] = eor(5, 5, word);
    round();
    round();
    w[n++] = eor(2, 2, word);
  }
  w[n++] = eor_imm(4, 4, kImm0xff);
  for (unsigned i = 0; i < 4; ++i) round();
  w[n++] = eor(0, 2, 3);
  w[n++] = eor(0, 0, 4);
  w[n++] = eor(0, 0, 5);
  w[n++] = and_imm(0, 0, kImmHigh32);
  w[n++] = kRet;
  memcpy(out + kRoutineEntry, w, n * 4);
  return kRoutineEntry + n * 4;
}

size_t emit_stub(uint32_t* out, uint64_t at, uint64_t routine, uint64_t site, uint32_t insn) {
  const uint32_t rd = insn & 31, rn = (insn >> 5) & 31, rm = (insn >> 16) & 31;
  size_t n = 0;
  out[n++] = sub_imm(kSp, kSp, kFrame);
  out[n++] = stp(0, 1, kSp, 0);
  out[n++] = stp(2, 3, kSp, 16);
  out[n++] = stp(4, 5, kSp, 32);
  out[n++] = stp(6, 7, kSp, 48);
  out[n++] = str(kLr, kSp, 64);
  // The operands as they were at the PACGA: Xn (XZR where 31), Xm (SP where 31).
  if (rn == 31) out[n++] = movz(0, 0, 0);
  else if (saved_slot(rn) >= 0) out[n++] = ldr(0, kSp, static_cast<uint32_t>(saved_slot(rn)));
  else out[n++] = mov(0, rn);
  if (rm == 31) out[n++] = add_imm(1, kSp, kFrame);
  else if (saved_slot(rm) >= 0) out[n++] = ldr(1, kSp, static_cast<uint32_t>(saved_slot(rm)));
  else out[n++] = mov(1, rm);
  if (!encode_branch(0x94000000u, at + n * 4, routine, &out[n])) return 0;  // BL
  ++n;
  // Xd: into its save slot where the restore below would put the old value back.
  if (rd != kZr) {
    if (saved_slot(rd) >= 0) out[n++] = str(0, kSp, static_cast<uint32_t>(saved_slot(rd)));
    else out[n++] = mov(rd, 0);
  }
  out[n++] = ldp(0, 1, kSp, 0);
  out[n++] = ldp(2, 3, kSp, 16);
  out[n++] = ldp(4, 5, kSp, 32);
  out[n++] = ldp(6, 7, kSp, 48);
  out[n++] = ldr(kLr, kSp, 64);
  out[n++] = add_imm(kSp, kSp, kFrame);
  if (!encode_b(at + n * 4, site + 4, &out[n])) return 0;
  ++n;
  return n * 4;
}

// ---- FJCVTZS inline stub & routine (Armv8.2 / Cortex-A78 speedup) ------------------------
namespace {

uint32_t mov_w(uint32_t d, uint32_t m) { return 0x2a0003e0u | (m << 16) | d; }
uint32_t movz_w(uint32_t d, uint32_t imm16, uint32_t hw) {
  return 0x52800000u | (hw << 21) | (imm16 << 5) | d;
}
uint32_t movk_w(uint32_t d, uint32_t imm16, uint32_t hw) {
  return 0x72800000u | (hw << 21) | (imm16 << 5) | d;
}
uint32_t lsr_imm(uint32_t d, uint32_t n, uint32_t shift) {
  return 0xd340fc00u | (shift << 16) | (n << 5) | d;
}
uint32_t ubfx(uint32_t d, uint32_t n, uint32_t lsb, uint32_t width) {
  return 0xd3400000u | (lsb << 16) | ((lsb + width - 1u) << 10) | (n << 5) | d;
}
uint32_t lsl_imm(uint32_t d, uint32_t n, uint32_t shift) {
  return 0xd3400000u | (((64u - shift) & 63u) << 16) | ((63u - shift) << 10) | (n << 5) | d;
}
uint32_t lslv(uint32_t d, uint32_t n, uint32_t m) { return 0x9ac02000u | (m << 16) | (n << 5) | d; }
uint32_t lsrv(uint32_t d, uint32_t n, uint32_t m) { return 0x9ac02400u | (m << 16) | (n << 5) | d; }
uint32_t orr_imm(uint32_t d, uint32_t n, uint32_t nrs) { return 0xb2000000u | (nrs << 10) | (n << 5) | d; }
uint32_t orr(uint32_t d, uint32_t n, uint32_t m) { return 0xaa000000u | (m << 16) | (n << 5) | d; }
uint32_t sub_w_imm(uint32_t d, uint32_t n, uint32_t imm12) {
  return 0x51000000u | (imm12 << 10) | (n << 5) | d;
}
uint32_t sub_x(uint32_t d, uint32_t n, uint32_t m) { return 0xcb000000u | (m << 16) | (n << 5) | d; }
uint32_t cmp_w_imm(uint32_t n, uint32_t imm12) { return 0x7100001fu | (imm12 << 10) | (n << 5); }
uint32_t cmp_x(uint32_t n, uint32_t m) { return 0xeb00001fu | (m << 16) | (n << 5); }
uint32_t csel_w(uint32_t d, uint32_t n, uint32_t m, uint32_t cond) {
  return 0x1a800000u | (m << 16) | (cond << 12) | (n << 5) | d;
}
uint32_t cset_w(uint32_t d, uint32_t cond) { return 0x1a9f07e0u | ((cond ^ 1u) << 12) | d; }
uint32_t fmov_x_d(uint32_t rd, uint32_t rn) { return 0x9e660000u | (rn << 5) | rd; }
uint32_t cbz_x(uint32_t rt, int32_t off_words) {
  return 0xb4000000u | (static_cast<uint32_t>(off_words & 0x7ffff) << 5) | rt;
}
uint32_t cbnz_x(uint32_t rt, int32_t off_words) {
  return 0xb5000000u | (static_cast<uint32_t>(off_words & 0x7ffff) << 5) | rt;
}
uint32_t tbnz_w(uint32_t rt, uint32_t bit, int32_t off_words) {
  return 0x37000000u | (bit << 19) | (static_cast<uint32_t>(off_words & 0x3fff) << 5) | rt;
}
uint32_t b_cond(uint32_t cond, int32_t off_words) {
  return 0x54000000u | (static_cast<uint32_t>(off_words & 0x7ffff) << 5) | cond;
}
uint32_t b_rel(int32_t off_words) {
  return 0x14000000u | (static_cast<uint32_t>(off_words) & 0x03ffffffu);
}
constexpr uint32_t kCondEq = 0, kCondNe = 1, kCondCs = 2, kCondHi = 8;
constexpr uint32_t kImmLow52 = (1u << 12) | (0u << 6) | 51u;   // 0x000fffffffffffff
constexpr uint32_t kImmBit52 = (1u << 12) | (12u << 6) | 0u;   // 0x0010000000000000
constexpr uint32_t kMrsFpcr = 0xd53b4400u;
constexpr uint32_t kMrsFpsr = 0xd53b4420u;
constexpr uint32_t kMsrFpsr = 0xd51b4420u;
constexpr uint32_t kMsrNzcv = 0xd51b4200u;
constexpr uint32_t kJscvtFrame = 128 + 64;  // red zone + x0-x5 + lr (16-aligned)

}  // namespace

size_t emit_jscvt_routine(uint8_t* out) {
  uint32_t w[kJscvtRoutineBytes / 4];
  size_t n = 0;
  auto patch_b = [&](size_t idx, size_t target, uint32_t mask_bits) {
    const int32_t off = static_cast<int32_t>(target) - static_cast<int32_t>(idx);
    w[idx] |= (static_cast<uint32_t>(off) & mask_bits) << (mask_bits == 0x03ffffffu ? 0 : 5);
  };

  // Input: x0 = IEEE-754 double bits.
  // Output: x0 = zero-extended uint32 result, NZCV = (exact ? Z : 0), FPSR |= exc.
  const size_t br_zero = n;
  w[n++] = cbz_x(0, 0);                     // +0.0: exact, result = 0, exc = 0
  w[n++] = lsr_imm(1, 0, 63);               // x1 = sign (0 or 1)
  w[n++] = ubfx(2, 0, 52, 11);              // x2 = exponent (0..0x7ff)
  w[n++] = and_imm(3, 0, kImmLow52);        // x3 = fraction (52 bits)
  w[n++] = movz_w(0, 0, 0);                 // default result = 0

  w[n++] = cmp_w_imm(2, 0x7ff);             // NaN / Inf?
  const size_t br_naninf = n;
  w[n++] = b_cond(kCondEq, 0);

  w[n++] = cmp_w_imm(2, 1023);              // |x| >= 1.0?
  const size_t br_ge1 = n;
  w[n++] = b_cond(kCondCs, 0);

  // |x| < 1.0 (includes -0.0 and denormals): result = 0, exact = false.
  const size_t br_exp_nz = n;
  w[n++] = cbnz_x(2, 0);                    // exp != 0 -> kInexact
  const size_t br_neg_zero = n;
  w[n++] = cbz_x(3, 0);                     // exp == 0 && frac == 0 (-0.0) -> exc = 0
  w[n++] = kMrsFpcr | 4u;                   // x4 = FPCR
  const size_t br_fz = n;
  w[n++] = tbnz_w(4, 24, 0);                // FPCR.FZ -> kInputDenormal (128)
  const size_t lbl_inexact = n;
  w[n++] = movz_w(4, 16, 0);                // exc = kInexact (1 << 4)
  const size_t br_done_exc1 = n;
  w[n++] = b_rel(0);

  const size_t lbl_denorm = n;
  w[n++] = movz_w(4, 128, 0);               // exc = kInputDenormal (1 << 7)
  const size_t br_done_exc2 = n;
  w[n++] = b_rel(0);

  const size_t lbl_naninf = n;
  w[n++] = movz_w(4, 1, 0);                 // exc = kInvalid (1 << 0)
  const size_t br_done_exc3 = n;
  w[n++] = b_rel(0);

  // |x| >= 1.0
  const size_t lbl_ge1 = n;
  w[n++] = sub_w_imm(2, 2, 1023);           // w2 = shift = exp - 1023
  w[n++] = orr_imm(3, 3, kImmBit52);        // x3 = significand = (1 << 52) | frac
  w[n++] = cmp_w_imm(2, 52);
  const size_t br_sh_ge52 = n;
  w[n++] = b_cond(kCondCs, 0);

  // shift < 52: right = 52 - shift; mag = sig >> right; integral = ((mag << right) == sig)
  w[n++] = movz_w(4, 52, 0);
  w[n++] = sub_x(4, 4, 2);                  // x4 = right
  w[n++] = lsrv(5, 3, 4);                   // x5 = mag
  w[n++] = lslv(4, 5, 4);                   // x4 = mag << right
  w[n++] = cmp_x(4, 3);
  w[n++] = cset_w(4, kCondEq);              // w4 = integral (0 or 1)
  const size_t br_have_mag1 = n;
  w[n++] = b_rel(0);

  // shift >= 52
  const size_t lbl_sh_ge52 = n;
  w[n++] = movz_w(5, 0, 0);                 // default mag = 0
  w[n++] = movz_w(4, 1, 0);                 // integral = 1
  w[n++] = cmp_w_imm(2, 84);
  const size_t br_have_mag2 = n;
  w[n++] = b_cond(kCondCs, 0);              // shift >= 84 -> mag = 0
  w[n++] = sub_w_imm(5, 2, 52);             // w5 = shift - 52 (0..31)
  w[n++] = lslv(5, 3, 5);                   // x5 = sig << (shift - 52)

  // Compute result = sign ? (0 - mag) : mag (zero-extended 32-bit in x0)
  const size_t lbl_have_mag = n;
  w[n++] = sub_x(3, kZr, 5);                // x3 = -mag
  w[n++] = cmp_w_imm(1, 0);
  w[n++] = csel_w(0, 3, 5, kCondNe);        // w0 = result (upper 32 bits of x0 zeroed)

  // in_range = (shift <= 31) && (mag <= (sign ? 0x80000000 : 0x7fffffff))
  w[n++] = cmp_w_imm(2, 31);
  const size_t br_oor1 = n;
  w[n++] = b_cond(kCondHi, 0);
  w[n++] = movz_w(3, 0xffff, 0);
  w[n++] = movk_w(3, 0x7fff, 1);            // x3 = 0x7fffffff
  w[n++] = add(3, 3, 1);                    // x3 = sign ? 0x80000000 : 0x7fffffff
  w[n++] = cmp_x(5, 3);
  const size_t br_oor2 = n;
  w[n++] = b_cond(kCondHi, 0);

  // In range: if integral == 1 -> exact (exc = 0, NZCV = Z), else kInexact (16, NZCV = 0).
  const size_t br_not_int = n;
  w[n++] = cbz_x(4, 0);
  const size_t lbl_exact = n;
  w[n++] = movz_w(4, 1, 0);
  w[n++] = lsl_imm(4, 4, 30);               // x4 = 0x40000000 (Z=1)
  w[n++] = kMsrNzcv | 4u;
  w[n++] = kRet;

  // Set FPSR |= x4, NZCV = 0, return.
  const size_t lbl_set_exc = n;
  w[n++] = kMrsFpsr | 5u;
  w[n++] = orr(5, 5, 4);
  w[n++] = kMsrFpsr | 5u;
  const size_t lbl_inexact_ret = n;
  w[n++] = kMsrNzcv | kZr;                  // NZCV = 0 (Z=0)
  w[n++] = kRet;

  // Patch all relative branches.
  patch_b(br_zero, lbl_exact, 0x7ffffu);
  patch_b(br_naninf, lbl_naninf, 0x7ffffu);
  patch_b(br_ge1, lbl_ge1, 0x7ffffu);
  patch_b(br_exp_nz, lbl_inexact, 0x7ffffu);
  patch_b(br_neg_zero, lbl_inexact_ret, 0x7ffffu);
  patch_b(br_fz, lbl_denorm, 0x3fffu);
  patch_b(br_done_exc1, lbl_set_exc, 0x03ffffffu);
  patch_b(br_done_exc2, lbl_set_exc, 0x03ffffffu);
  patch_b(br_done_exc3, lbl_set_exc, 0x03ffffffu);
  patch_b(br_sh_ge52, lbl_sh_ge52, 0x7ffffu);
  patch_b(br_have_mag1, lbl_have_mag, 0x03ffffffu);
  patch_b(br_have_mag2, lbl_have_mag, 0x7ffffu);
  patch_b(br_oor1, lbl_naninf, 0x7ffffu);
  patch_b(br_oor2, lbl_naninf, 0x7ffffu);
  patch_b(br_not_int, lbl_inexact, 0x7ffffu);

  if (n * 4 > kJscvtRoutineBytes) return 0;
  memcpy(out, w, n * 4);
  return n * 4;
}

size_t emit_jscvt_stub(uint32_t* out, uint64_t at, uint64_t routine, uint64_t site, uint32_t insn) {
  const uint32_t rd = insn & 31u, rn = (insn >> 5) & 31u;
  size_t n = 0;
  out[n++] = sub_imm(kSp, kSp, kJscvtFrame);
  out[n++] = stp(0, 1, kSp, 0);
  out[n++] = stp(2, 3, kSp, 16);
  out[n++] = stp(4, 5, kSp, 32);
  out[n++] = str(kLr, kSp, 48);
  out[n++] = fmov_x_d(0, rn);               // x0 = raw double bits from Dn (FP regs untouched)
  if (!encode_branch(0x94000000u, at + n * 4, routine, &out[n])) return 0;  // BL
  ++n;
  if (rd != kZr) {
    if (rd <= 5) out[n++] = str(0, kSp, rd * 8);  // x0 is already zero-extended uint32
    else out[n++] = mov_w(rd, 0);
  }
  out[n++] = ldp(0, 1, kSp, 0);
  out[n++] = ldp(2, 3, kSp, 16);
  out[n++] = ldp(4, 5, kSp, 32);
  out[n++] = ldr(kLr, kSp, 48);
  out[n++] = add_imm(kSp, kSp, kJscvtFrame);
  if (!encode_b(at + n * 4, site + 4, &out[n])) return 0;
  ++n;
  return n * 4;
}

}  // namespace idroid::pacga
