// SPDX-License-Identifier: GPL-3.0-or-later

#include "isa_compat.h"

#include <asm/sigcontext.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/uio.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <bit>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <new>

#include "loader.h"
#include "lock.h"
#include "log.h"
#include "pacga.h"
#include "plain_forms.h"
#include "vm.h"

namespace idroid { extern char g_exe_path[1024]; }

namespace idroid::isa_compat {
namespace {

bool g_jscvt, g_address_pac, g_generic_pac, g_rcpc, g_sha3;
std::atomic<bool> g_cntpct{false};
bool g_pacga_stubs = true;
bool g_soft_pacga = false;
std::array<uint64_t, 2> g_generic_key;
std::atomic<uint64_t> g_trap_total{0}, g_trap_jscvt{0}, g_trap_pacga{0}, g_trap_paca{0}, g_trap_sha3{0};
std::atomic<uint64_t> g_jm_total{0}, g_jm_keep{0}, g_jm_noncache{0}, g_jm_full{0}, g_jm_wfail{0}, g_jm_other{0};
std::atomic<uint64_t> g_paca_miss_total{0};
std::atomic_flag g_paca_miss_lock = ATOMIC_FLAG_INIT;
struct PacaSite {
  uint64_t pc;
  uint32_t insn;
  uint32_t ranges_n;
  const char* why;
  uint64_t hits;
};
constexpr size_t kMaxPacaSites = 6;
PacaSite g_paca_sites[kMaxPacaSites];
uint32_t g_paca_uniq = 0;
uint64_t g_paca_ovf = 0;

const char* exe_base() {
  const char* s = strrchr(g_exe_path, '/');
  return s ? s + 1 : (g_exe_path[0] ? g_exe_path : "?");
}

void record_paca_miss(uint64_t pc, uint32_t insn, const char* why, int ranges_n) {
  const uint64_t n = g_paca_miss_total.fetch_add(1, std::memory_order_relaxed) + 1;
  uint64_t top1_pc = pc, top2_pc = 0;
  uint32_t top1_insn = insn, top2_insn = 0;
  uint64_t top1_hits = 0, top2_hits = 0;
  const char* top1_why = why;
  const char* top2_why = "-";
  uint32_t uniq = 0;
  uint64_t ovf = 0;
  bool should_log = (n == 1 || n == 100 || n == 1000 || n == 10000 || (n % 250000) == 0);
  if (!g_paca_miss_lock.test_and_set(std::memory_order_acquire)) {
    bool found = false;
    for (uint32_t i = 0; i < g_paca_uniq; ++i) {
      if (g_paca_sites[i].pc == pc) {
        g_paca_sites[i].hits++;
        g_paca_sites[i].why = why;
        g_paca_sites[i].ranges_n = static_cast<uint32_t>(ranges_n);
        found = true;
        break;
      }
    }
    if (!found) {
      if (g_paca_uniq < kMaxPacaSites) {
        g_paca_sites[g_paca_uniq++] = {pc, insn, static_cast<uint32_t>(ranges_n), why, 1};
      } else {
        ++g_paca_ovf;
      }
    }
    if (should_log) {
      uniq = g_paca_uniq;
      ovf = g_paca_ovf;
      int i1 = -1, i2 = -1;
      for (uint32_t i = 0; i < g_paca_uniq; ++i) {
        if (i1 < 0 || g_paca_sites[i].hits > g_paca_sites[i1].hits) {
          i2 = i1;
          i1 = static_cast<int>(i);
        } else if (i2 < 0 || g_paca_sites[i].hits > g_paca_sites[i2].hits) {
          i2 = static_cast<int>(i);
        }
      }
      if (i1 >= 0) {
        top1_pc = g_paca_sites[i1].pc;
        top1_insn = g_paca_sites[i1].insn;
        top1_why = g_paca_sites[i1].why;
        top1_hits = g_paca_sites[i1].hits;
      }
      if (i2 >= 0) {
        top2_pc = g_paca_sites[i2].pc;
        top2_insn = g_paca_sites[i2].insn;
        top2_why = g_paca_sites[i2].why;
        top2_hits = g_paca_sites[i2].hits;
      }
    }
    g_paca_miss_lock.clear(std::memory_order_release);
  }
  if (should_log) {
    logf("ikernel: paca-miss: exe=%s n=%llu why=%s pc=%#llx insn=%#x r=%d uniq=%u ovf=%llu top=[%#llx/%#x:%s:%llu,%#llx/%#x:%s:%llu]",
         exe_base(), (unsigned long long)n, why, (unsigned long long)pc, insn, ranges_n,
         uniq, (unsigned long long)ovf,
         (unsigned long long)top1_pc, top1_insn, top1_why, (unsigned long long)top1_hits,
         (unsigned long long)top2_pc, top2_insn, top2_why, (unsigned long long)top2_hits);
  }
}

void record_jscvt_miss(uint64_t pc, uint32_t insn, const char* why) {
  if (!why || strcmp(why, "ok") == 0) return;
  if (strcmp(why, "keep") == 0) g_jm_keep.fetch_add(1, std::memory_order_relaxed);
  else if (strcmp(why, "non_cache") == 0) g_jm_noncache.fetch_add(1, std::memory_order_relaxed);
  else if (strcmp(why, "full") == 0 || strcmp(why, "range") == 0) g_jm_full.fetch_add(1, std::memory_order_relaxed);
  else if (strcmp(why, "wfail") == 0) g_jm_wfail.fetch_add(1, std::memory_order_relaxed);
  else g_jm_other.fetch_add(1, std::memory_order_relaxed);
  const uint64_t n = g_jm_total.fetch_add(1, std::memory_order_relaxed) + 1;
  if (n == 1 || n == 100 || n == 1000 || n == 10000 || (n % 50000) == 0) {
    logf("ikernel: jscvt-miss: exe=%s n=%llu why=%s pc=%#llx insn=%#x keep=%llu non_cache=%llu full=%llu wfail=%llu other=%llu",
         exe_base(), (unsigned long long)n, why, (unsigned long long)pc, insn,
         (unsigned long long)g_jm_keep.load(std::memory_order_relaxed),
         (unsigned long long)g_jm_noncache.load(std::memory_order_relaxed),
         (unsigned long long)g_jm_full.load(std::memory_order_relaxed),
         (unsigned long long)g_jm_wfail.load(std::memory_order_relaxed),
         (unsigned long long)g_jm_other.load(std::memory_order_relaxed));
  }
}

void count_trap(std::atomic<uint64_t>& kind) {
  kind.fetch_add(1, std::memory_order_relaxed);
  const uint64_t n = g_trap_total.fetch_add(1, std::memory_order_relaxed) + 1;
  if (n == 1000 || n == 10000 || (n % 50000) == 0) {
    logf("ikernel: isa-traps: exe=%s total=%llu jscvt=%llu pacga=%llu paca=%llu sha3=%llu",
         exe_base(),
         (unsigned long long)n,
         (unsigned long long)g_trap_jscvt.load(std::memory_order_relaxed),
         (unsigned long long)g_trap_pacga.load(std::memory_order_relaxed),
         (unsigned long long)g_trap_paca.load(std::memory_order_relaxed),
         (unsigned long long)g_trap_sha3.load(std::memory_order_relaxed));
  }
}

fpsimd_context* fp_context(mcontext_t& m) {
  auto* p = m.__reserved;
  auto* end = p + sizeof m.__reserved;
  while (static_cast<size_t>(end - p) >= sizeof(_aarch64_ctx)) {
    auto* header = reinterpret_cast<_aarch64_ctx*>(p);
    if (header->size < sizeof *header || (header->size & 15) || header->size > end - p)
      break;
    if (header->magic == FPSIMD_MAGIC && header->size == sizeof(fpsimd_context))
      return reinterpret_cast<fpsimd_context*>(p);
    p += header->size;
  }
  return nullptr;
}

// FJCVTZS truncates toward zero modulo 2^32. The Z flag records whether the
// signed conversion was exact, with negative zero treated as inexact.
bool jscvt(mcontext_t& m, uint32_t insn) {
  auto* fp = fp_context(m);
  if (!fp || (fp->fpcr & 3)) return false;  // Alternate FP modes (AH/FIZ).
  const uint64_t bits = fp->vregs[(insn >> 5) & 31];
  const unsigned exponent = (bits >> 52) & 0x7ff;
  const uint64_t fraction = bits & ((1ull << 52) - 1);
  const bool negative = bits >> 63;
  constexpr uint32_t kInvalid = 1u, kInexact = 1u << 4, kInputDenormal = 1u << 7;
  uint32_t result = 0, exception = 0;
  bool exact = bits == 0;

  if (exponent == 0x7ff) {
    exception = kInvalid;
  } else if (exponent < 1023) {
    if (exponent || fraction)
      exception = exponent == 0 && (fp->fpcr & (1u << 24)) ? kInputDenormal : kInexact;
  } else {
    const unsigned shift = exponent - 1023;
    const uint64_t significand = (1ull << 52) | fraction;
    uint64_t magnitude = 0;
    bool integral = true;
    if (shift < 52) {
      const unsigned right = 52 - shift;
      magnitude = significand >> right;
      integral = (significand & ((1ull << right) - 1)) == 0;
    } else if (shift < 84) {
      magnitude = significand << (shift - 52);
    }
    result = static_cast<uint32_t>(negative ? 0 - magnitude : magnitude);
    const bool in_range = shift <= 31 && magnitude <= (negative ? 0x80000000ull : 0x7fffffffull);
    exception = !in_range ? kInvalid : !integral ? kInexact : 0;
    exact = exception == 0;
  }
  if (fp->fpcr & (exception << 8)) return false;  // Trapping FP exceptions.
  fp->fpsr |= exception;
  if ((insn & 31) != 31) m.regs[insn & 31] = result;
  m.pstate = (m.pstate & ~0xf0000000ull) | (exact ? 1ull << 30 : 0);
  m.pc += 4;
  return true;
}

// Software PACGA yields a keyed 32-bit code in the upper half of the result
// (kernel/pacga.cpp). Keep the key across guest forks so related processes compute the
// same code; the stubs that replace a trapping PACGA read this same key (patch_pacga).
uint64_t generic_code(uint64_t pointer, uint64_t modifier) {
  return pacga::code(g_generic_key.data(), pointer, modifier);
}

// PACGA Xd, Xn, Xm|SP.
bool generic_pac(mcontext_t& m, unsigned rm, unsigned rn, unsigned rd) {
  if (rd != 31) m.regs[rd] = generic_code(rn == 31 ? 0 : m.regs[rn], rm == 31 ? m.sp : m.regs[rm]);
  m.pc += 4;
  return true;
}

// ---- traps replaced by plain instructions ----
//
// Each instruction the processor lacks costs a signal and its return, some microseconds, every
// time. The shared cache has its plain forms already (tools/fwprep/cache.go); the programs, their
// frameworks and the GPU's Metal bundle have not, and nearly every function of theirs returns with
// one. So the first trap in a page of such an image rewrites the page: only the pages that run are
// copied, and only what the Mach-O header calls instructions is looked at. PACGA and FJCVTZS have no
// plain form and go on being done in software.
plain_forms::CodeRanges g_ranges;
plain_forms::CodeRanges g_jit_ranges;
plain_forms::CodeRanges g_jit_rwx_ranges;
Lock g_ranges_lock;
std::atomic<uint64_t> g_jit_patched{0};
std::atomic<uint64_t> g_jit_wfail{0};
std::atomic<uint64_t> g_cc_traps{0};
std::atomic<uint64_t> g_cc_patched{0};
std::atomic<uint64_t> g_cc_wfail{0};
constexpr uint64_t kCoreCryptoPatchAfter = 30000;

bool corecrypto_patch_allowed() {
  static const bool enabled = []() {
    const char* e = getenv("IDROID_NO_CC_PATCH");
    return !(e && e[0] == '1');
  }();
  if (!enabled) return false;
  const char* base = exe_base();
  return strcmp(base, "launchd") != 0 && strcmp(base, "?") != 0;
}

bool rewrite_corecrypto_word(uint64_t pc, uint32_t insn, uint32_t plain) {
  if ((pc & 3) || !plain || !loader::in_pacga_keep(pc)) return false;
  if (!corecrypto_patch_allowed()) return false;
  const uint64_t seen = g_cc_traps.fetch_add(1, std::memory_order_relaxed) + 1;
  if (seen < kCoreCryptoPatchAfter) return false;
  uint64_t patched = 0, wfail = 0;
  bool ok = false;
  {
    Hold hold(g_ranges_lock);
    const uint32_t cur = __atomic_load_n(reinterpret_cast<const uint32_t*>(pc), __ATOMIC_ACQUIRE);
    if (cur == plain) return true;
    if (cur != insn) return false;
    // cache_kept = false so exec() discards private COW pages modified in libcorecrypto.dylib.
    if (vm::write_code(pc, &plain, 4, false)) {
      patched = g_cc_patched.fetch_add(1, std::memory_order_relaxed) + 1;
      ok = true;
    } else {
      wfail = g_cc_wfail.fetch_add(1, std::memory_order_relaxed) + 1;
    }
  }
  if (ok && (patched == 1 || patched == 100 || patched == 500 || patched == 1000 || (patched % 5000) == 0)) {
    logf("ikernel: cc-paca: exe=%s patched=%llu wfail=%llu pc=%#llx",
         exe_base(), (unsigned long long)patched, (unsigned long long)g_cc_wfail.load(std::memory_order_relaxed),
         (unsigned long long)pc);
  } else if (!ok && wfail && (wfail == 1 || wfail == 100)) {
    logf("ikernel: cc-paca: exe=%s patched=%llu wfail=%llu pc=%#llx",
         exe_base(), (unsigned long long)g_cc_patched.load(std::memory_order_relaxed),
         (unsigned long long)wfail, (unsigned long long)pc);
  }
  return ok;
}

void log_jit_stats(uint64_t patched, uint64_t wfail, int err, uint64_t pc) {
  logf("ikernel: jit-paca: exe=%s patched=%llu wfail=%llu err=%d pc=%#llx",
       exe_base(), (unsigned long long)patched, (unsigned long long)wfail, err,
       (unsigned long long)pc);
}

plain_forms::Lacks lacks() {
  return {g_address_pac, g_rcpc, g_cntpct.load(std::memory_order_relaxed)};
}

// The trap at pc: true when its page has been rewritten and the instruction is to run again.
bool rewrite_page(uint64_t pc, const char** miss_why = nullptr, int* ranges_n = nullptr) {
  static uint32_t words[vm::kPage / 4];  // (under the lock)
  const auto l = lacks();
  if (!l.address_pac && !l.rcpc && !l.cntpct) {
    if (miss_why) *miss_why = "no_lack";
    return false;
  }
  Hold hold(g_ranges_lock);
  if (ranges_n) *ranges_n = g_ranges.count;
  if (!g_ranges.contains(pc)) {
    if (miss_why) {
      if (loader::in_pacga_keep(pc)) *miss_why = "keep";
      else if (loader::in_shared_cache_exec(pc)) *miss_why = "cache";
      else *miss_why = "untracked";
    }
    return false;
  }
  const uint64_t page = vm::round_down(pc), page_end = page + vm::kPage;
  // Runs of sections are written each for itself: what lies between them may not even be mapped.
  bool done = false;
  bool covered_changed = false;
  bool covered_wfail = false;
  for (int i = 0; i < g_ranges.count; ++i) {
    const auto& r = g_ranges.ranges[i];
    const uint64_t lo = r.lo > page ? r.lo : page;
    const uint64_t hi = r.hi < page_end ? r.hi : page_end;
    if (lo >= hi) continue;
    const size_t count = (hi - lo) / 4;
    memcpy(words, reinterpret_cast<const void*>(lo), count * 4);
    bool changed = false;
    for (size_t k = 0; k < count; ++k)
      if (const uint32_t p = plain_forms::plain_form(words[k], l)) words[k] = p, changed = true;
    if (!changed) continue;
    if (pc >= lo && pc < hi) covered_changed = true;
    if (!vm::write_code(lo, words, count * 4)) {
      if (pc >= lo && pc < hi) covered_wfail = true;
      continue;
    }
    if (pc >= lo && pc < hi) done = true;
  }
  if (!done && miss_why) {
    if (covered_wfail) *miss_why = "wfail";
    else if (!covered_changed) *miss_why = "no_change";
    else *miss_why = "race";
  }
  return done;
}

// Rewrites only the exact trapping word at pc inside a tracked JIT / anonymous executable region.
// Never scans neighboring words (avoiding literal pools) and never uses mremap (preserving shared
// writable aliases used by JavaScriptCore MAP_JIT).
bool in_jit_ranges(uint64_t pc) {
  Hold hold(g_ranges_lock);
  return g_jit_ranges.contains(pc);
}

bool rewrite_jit_word(uint64_t pc, uint32_t insn, uint32_t plain, const char** miss_why = nullptr) {
  if ((pc & 3) || !plain) return false;
  uint64_t patched = 0, wfail = 0;
  int fail_err = 0;
  bool ok = false;
  {
    Hold hold(g_ranges_lock);
    if (!g_jit_ranges.contains(pc)) return false;
    auto* target = reinterpret_cast<uint32_t*>(pc);
    const uint32_t cur = __atomic_load_n(target, __ATOMIC_ACQUIRE);
    if (cur == plain) return true;
    if (cur != insn) {
      if (miss_why) *miss_why = "jit_chg";
      return false;
    }
    const bool already_rw = g_jit_rwx_ranges.contains(pc);
    const int saved_errno = errno;
    void* page = reinterpret_cast<void*>(vm::round_down(pc));
    if (!already_rw && mprotect(page, vm::kPage, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
      fail_err = errno;
      errno = saved_errno;
      wfail = g_jit_wfail.fetch_add(1, std::memory_order_relaxed) + 1;
      if (miss_why) *miss_why = "jit_wfail";
    } else {
      __atomic_store_n(target, plain, __ATOMIC_RELEASE);
      char* cp = reinterpret_cast<char*>(pc);
      __builtin___clear_cache(cp, cp + 4);
      if (!already_rw) mprotect(page, vm::kPage, PROT_READ | PROT_EXEC);
      errno = saved_errno;
      patched = g_jit_patched.fetch_add(1, std::memory_order_relaxed) + 1;
      ok = true;
    }
  }
  if (ok && (patched == 1 || patched == 100 || patched == 1000 || patched == 5000 ||
             patched == 10000 || (patched % 50000) == 0)) {
    log_jit_stats(patched, g_jit_wfail.load(std::memory_order_relaxed), 0, pc);
  } else if (!ok && wfail && (wfail == 1 || wfail == 100 || wfail == 1000)) {
    log_jit_stats(g_jit_patched.load(std::memory_order_relaxed), wfail, fail_err, pc);
  }
  return ok;
}

// The trap at pc was taken before another thread rewrote its page: the word is plain by now.
bool rewritten_meanwhile(uint64_t pc) {
  const auto l = lacks();
  if (!l.address_pac && !l.rcpc && !l.cntpct) return false;
  Hold hold(g_ranges_lock);
  const bool tracked = g_ranges.contains(pc) || g_jit_ranges.contains(pc) ||
                       (corecrypto_patch_allowed() && loader::in_pacga_keep(pc));
  if (!tracked || !plain_forms::is_plain(__atomic_load_n(reinterpret_cast<const uint32_t*>(pc), __ATOMIC_ACQUIRE)))
    return false;
  char* cp = reinterpret_cast<char*>(pc);
  __builtin___clear_cache(cp, cp + 4);
  return true;
}

// The cache already contains unsigned addresses and ikernel disables guest
// address-authentication keys on hosts that implement them. The shared cache's
// authenticated branches, PAC/AUT, XPACD and most LDRAA are rewritten to plain forms when
// it is prepared, and XPACI and the stubs' BRAA where fwprep ran on a host without PAuth
// (tools/fwprep/cache.go: rewriteCode); what reaches here is the LDRAA whose offset no LDR
// takes, corecrypto, and code outside the cache (dyld, the programs).
bool address_pac(mcontext_t& m, uint32_t insn) {
  const uint32_t op = insn & 0xffffe000u;
  const uint32_t unary = insn & 0xffffffe0u;
  if (op == 0xdac10000u || (op == 0xdac12000u && ((insn >> 5) & 31) == 31) ||
      unary == 0xdac143e0u || unary == 0xdac147e0u) {
    m.pc += 4;  // PAC/AUT, their zero-modifier variants, and XPAC.
    return true;
  }

  const uint32_t branch = insn & 0xffdff800u;
  const bool reg_branch = branch == 0xd71f0800u ||
      (branch == 0xd61f0800u && (insn & 31) == 31);
  const bool ret = insn == 0xd65f0bffu || insn == 0xd65f0fffu;
  if (reg_branch || ret) {
    const unsigned reg = ret ? 30 : (insn >> 5) & 31;
    if (reg == 31) return false;
    const uint64_t target = m.regs[reg];
    if ((target & 3) || !vm::range_in_guest(target, 4)) return false;
    if (!ret && (insn & (1u << 21))) m.regs[30] = m.pc + 4;
    m.pc = target;
    return true;
  }

  if ((insn & 0xff200400u) != 0xf8200400u) return false;  // LDRAA/LDRAB.
  const unsigned rn = (insn >> 5) & 31;
  const unsigned rt = insn & 31;
  const bool write_back = insn & (1u << 11);
  if (write_back && rn == rt && rn != 31) return false;
  if (rn == 31 && (m.sp & 15)) return false;
  const int imm = static_cast<int>((insn >> 12) & 0x1ff) - static_cast<int>((insn >> 13) & 0x200);
  const uint64_t addr = (rn == 31 ? m.sp : m.regs[rn]) + imm * 8;
  uint64_t value;
  if (!vm::range_in_guest(addr, sizeof value)) return false;
  iovec local{&value, sizeof value};
  iovec remote{reinterpret_cast<void*>(addr), sizeof value};
  // A bad guest operand should fail without faulting in the host signal handler.
  const int saved_errno = errno;
  const auto bytes = process_vm_readv(getpid(), &local, 1, &remote, 1, 0);
  errno = saved_errno;
  if (bytes != sizeof value) return false;
  if (rt != 31) m.regs[rt] = value;
  if (write_back) {
    if (rn == 31) m.sp = addr;
    else m.regs[rn] = addr;
  }
  m.pc += 4;
  return true;
}

// LDAPR{B,H}: a load-acquire, done as LDAR's stronger one. The shared cache's are LDAR
// already where fwprep ran on a host without RCpc (tools/fwprep/cache.go); this is for the
// rest (corecrypto, dyld, the programs).
bool ldapr(mcontext_t& m, uint32_t insn) {
  const unsigned size = 1u << (insn >> 30);
  const unsigned rn = (insn >> 5) & 31;
  const unsigned rt = insn & 31;
  const uint64_t addr = rn == 31 ? m.sp : m.regs[rn];
  // What the hardware would fault on faults here too: unaligned, or not readable (looked at
  // without touching it, so as not to fault in the signal handler).
  if ((addr & (size - 1)) || !vm::range_in_guest(addr, size)) return false;
  uint64_t probe;
  iovec local{&probe, size};
  iovec remote{reinterpret_cast<void*>(addr), size};
  const int saved_errno = errno;
  const auto bytes = process_vm_readv(getpid(), &local, 1, &remote, 1, 0);
  errno = saved_errno;
  if (bytes != static_cast<ssize_t>(size)) return false;
  uint64_t value;
  switch (size) {
    case 1: value = __atomic_load_n(reinterpret_cast<uint8_t*>(addr), __ATOMIC_ACQUIRE); break;
    case 2: value = __atomic_load_n(reinterpret_cast<uint16_t*>(addr), __ATOMIC_ACQUIRE); break;
    case 4: value = __atomic_load_n(reinterpret_cast<uint32_t*>(addr), __ATOMIC_ACQUIRE); break;
    default: value = __atomic_load_n(reinterpret_cast<uint64_t*>(addr), __ATOMIC_ACQUIRE); break;
  }
  if (rt != 31) m.regs[rt] = value;
  m.pc += 4;
  return true;
}

// FEAT_SHA3 (EOR3, BCAX, RAX1, XAR): Apple Silicon arm64e binaries (such as macOS
// Installer Progress and SecurityAgent) emit these without a runtime capability check,
// trapping with SIGILL on ARMv8.2-A CPUs like Cortex-A76/A55.
bool sha3(mcontext_t& m, uint32_t insn) {
  auto* fp = fp_context(m);
  if (!fp) return false;
  const unsigned rd = insn & 31;
  const unsigned rn = (insn >> 5) & 31;
  const unsigned rm = (insn >> 16) & 31;
  if ((insn & 0xffe08000u) == 0xce000000u) {  // EOR3 Vd.16B, Vn.16B, Vm.16B, Va.16B
    const unsigned ra = (insn >> 10) & 31;
    fp->vregs[rd] = fp->vregs[rn] ^ fp->vregs[rm] ^ fp->vregs[ra];
  } else if ((insn & 0xffe08000u) == 0xce200000u) {  // BCAX Vd.16B, Vn.16B, Vm.16B, Va.16B
    const unsigned ra = (insn >> 10) & 31;
    fp->vregs[rd] = fp->vregs[rn] ^ (fp->vregs[rm] & ~fp->vregs[ra]);
  } else if ((insn & 0xffe0fc00u) == 0xce608c00u) {  // RAX1 Vd.2D, Vn.2D, Vm.2D
    uint64_t n[2], b[2], d[2];
    memcpy(n, &fp->vregs[rn], sizeof n);
    memcpy(b, &fp->vregs[rm], sizeof b);
    d[0] = n[0] ^ std::rotl(b[0], 1);
    d[1] = n[1] ^ std::rotl(b[1], 1);
    memcpy(&fp->vregs[rd], d, sizeof d);
  } else if ((insn & 0xffe00000u) == 0xce800000u) {  // XAR Vd.2D, Vn.2D, Vm.2D, #imm6
    const int imm6 = static_cast<int>((insn >> 10) & 63u);
    uint64_t n[2], b[2], d[2];
    memcpy(n, &fp->vregs[rn], sizeof n);
    memcpy(b, &fp->vregs[rm], sizeof b);
    d[0] = std::rotr(n[0] ^ b[0], imm6);
    d[1] = std::rotr(n[1] ^ b[1], imm6);
    memcpy(&fp->vregs[rd], d, sizeof d);
  } else {
    return false;
  }
  m.pc += 4;
  return true;
}

}  // namespace

bool emulates_address_pac() { return g_address_pac; }
bool emulates_generic_pac() { return g_generic_pac; }
bool emulates_jscvt() { return g_jscvt; }
const uint64_t* generic_key() { return g_generic_key.data(); }
void set_pacga_stubs(bool on) { g_pacga_stubs = on; }
void set_soft_pacga(bool on) { g_soft_pacga = on; }
bool pacga_stubs() { return (g_generic_pac || g_soft_pacga) && g_pacga_stubs; }
bool jscvt_stubs() { return g_jscvt && g_pacga_stubs; }

void init() {
  const unsigned long hwcap = getauxval(AT_HWCAP);
  g_jscvt = !(hwcap & HWCAP_JSCVT);
  g_address_pac = !(hwcap & HWCAP_PACA);
  g_generic_pac = !(hwcap & HWCAP_PACG);
  g_rcpc = !(hwcap & HWCAP_LRCPC);
  g_sha3 = !(hwcap & HWCAP_SHA3);
  // (also where the processor has PACGA: the shared cache may ask for it all the same, see emulate())
  if (getrandom(g_generic_key.data(), sizeof g_generic_key, 0) != sizeof g_generic_key)
    fatal("cannot initialize software PACGA key");
  if (g_jscvt || g_address_pac || g_generic_pac || g_rcpc || g_sha3)
    ILOG(kLoad, "software ARM64 instructions:%s%s%s%s%s", g_jscvt ? " JSCVT" : "",
         g_address_pac ? " address PAuth" : "", g_generic_pac ? " PACGA" : "",
         g_rcpc ? " RCpc" : "", g_sha3 ? " SHA3" : "");
}

// The host lets a guest read these counters only where its kernel enables them at EL0 (CNTKCTL_EL1),
// and Android leaves the physical counter off: a guest that times its frames reads CNTPCT_EL0 and
// takes SIGILL. Both counters count the same ticks at the same rate, so the physical one answers
// with the virtual one's reading, and CNTFRQ_EL0 with the host's rate.
static uint64_t host_counter() {
  uint64_t v;
  asm volatile("isb; mrs %0, cntvct_el0" : "=r"(v));
  return v;
}

static uint64_t host_frequency() {
  uint64_t f;
  asm volatile("mrs %0, cntfrq_el0" : "=r"(f));
  return f;
}

void note_image(uint64_t header, uint64_t len) {
  Hold hold(g_ranges_lock);
  g_ranges.forget(header, header + len);
  plain_forms::each_code_section(header, len, [](uint64_t lo, uint64_t hi) { g_ranges.add(lo, hi); });
}

void note_jit(uint64_t addr, uint64_t len, bool writable) {
  if (!len) return;
  Hold hold(g_ranges_lock);
  g_jit_ranges.forget(addr, addr + len);
  g_jit_rwx_ranges.forget(addr, addr + len);
  g_jit_ranges.add(addr, addr + len);
  if (writable) g_jit_rwx_ranges.add(addr, addr + len);
}

void note_copy(uint64_t src, uint64_t dst, uint64_t len) {
  Hold hold(g_ranges_lock);
  g_ranges.copy(src, dst, len);
  g_jit_ranges.copy(src, dst, len);
}

void forget(uint64_t addr, uint64_t len) {
  Hold hold(g_ranges_lock);
  g_ranges.forget(addr, addr + len);
  g_jit_ranges.forget(addr, addr + len);
  g_jit_rwx_ranges.forget(addr, addr + len);
}

void reset_after_fork() {
  new (&g_ranges_lock) Lock();
  g_paca_miss_lock.clear(std::memory_order_release);
}  // (the lock may be another thread's, not here)

void forget_all() {
  reset_after_fork();
  g_ranges.count = 0;
  g_jit_ranges.count = 0;
  g_jit_rwx_ranges.count = 0;
  g_cc_traps.store(0, std::memory_order_relaxed);
  g_cc_patched.store(0, std::memory_order_relaxed);
  g_cc_wfail.store(0, std::memory_order_relaxed);
}

bool emulate(ucontext_t* uc) {
  auto& m = uc->uc_mcontext;
  uint32_t insn;
  memcpy(&insn, reinterpret_cast<void*>(m.pc), sizeof insn);
  // Before the feature flags: a host that has all of JSCVT, PAuth and RCpc still traps these.
  const uint32_t op = insn & 0xffffffe0u;
  if (op == 0xd53be020u) {  // mrs xN, CNTPCT_EL0
    g_cntpct.store(true, std::memory_order_relaxed);
    if (rewrite_page(m.pc) || rewrite_jit_word(m.pc, insn, 0xd53be040u | (insn & 31u))) return true;
  }
  if (op == 0xd53be000u ||  // mrs xN, CNTFRQ_EL0
      op == 0xd53be020u ||  // mrs xN, CNTPCT_EL0
      op == 0xd53be040u) {  // mrs xN, CNTVCT_EL0
    const unsigned rt = insn & 31;
    if (rt != 31) m.regs[rt] = op == 0xd53be000u ? host_frequency() : host_counter();
    m.pc += 4;
    return true;
  }
  // PACGA where fwprep found the host's cores to disagree on it: UDF #(1<<15 | m<<10 | n<<5 | d), in
  // the shared cache alone (tools/fwprep/cache.go: Options.SoftPacga).
  if (pacga::is_soft_pacga(insn) && m.pc >= vm::kSharedRegionBase && m.pc < vm::kAllocHint) {
    const uint64_t site = m.pc;
    generic_pac(m, (insn >> 10) & 31, (insn >> 5) & 31, insn & 31);
    if (pacga_stubs()) loader::patch_pacga(site, insn);
    return true;
  }
  // Another thread may have rewritten a shared-cache PACGA, SoftPacga UDF, or FJCVTZS to its stub after this thread trapped.
  if ((pacga_stubs() || jscvt_stubs()) && loader::is_pacga_branch(m.pc, insn)) return true;
  if (!g_jscvt && !g_address_pac && !g_generic_pac && !g_rcpc && !g_sha3) return false;
  const char* paca_why = nullptr;
  int ranges_n = 0;
  const uint32_t plain = plain_forms::plain_form(insn, lacks());
  const bool has_plain = plain != 0;
  if (has_plain && (rewrite_page(m.pc, &paca_why, &ranges_n) ||
                    rewrite_jit_word(m.pc, insn, plain, &paca_why) ||
                    rewrite_corecrypto_word(m.pc, insn, plain))) return true;
  if (g_jscvt && (insn & 0xfffffc00u) == 0x1e7e0000u) {
    const uint64_t site = m.pc;
    if (!jscvt(m, insn)) return false;
    count_trap(g_trap_jscvt);
    if (jscvt_stubs()) {
      const char* why = loader::patch_jscvt(site, insn);
      if (strcmp(why, "non_cache") == 0 && !loader::in_shared_cache_exec(site) && in_jit_ranges(site)) {
        uint32_t branch = 0;
        const char* jwhy = loader::emit_jit_jscvt_stub(site, insn, &branch);
        if (strcmp(jwhy, "ok") == 0) {
          why = rewrite_jit_word(site, insn, branch) ? "ok" : "jit_wfail";
        } else {
          why = jwhy;
        }
      }
      record_jscvt_miss(site, insn, why);
    }
    return true;
  }
  if (g_sha3 && (insn & 0xff000000u) == 0xce000000u) {
    if (!sha3(m, insn)) return false;
    count_trap(g_trap_sha3);
    return true;
  }
  if (g_generic_pac && pacga::is_pacga(insn)) {
    const unsigned rd = insn & 31;
    const unsigned rn = (insn >> 5) & 31;
    const unsigned rm = (insn >> 16) & 31;
    if (rd != 31) m.regs[rd] = generic_code(rn == 31 ? 0 : m.regs[rn], rm == 31 ? m.sp : m.regs[rm]);
    count_trap(g_trap_pacga);
    // This one is done; the next run at this site takes a stub instead, where it can.
    if (pacga_stubs()) loader::patch_pacga(m.pc, insn);
    m.pc += 4;
    return true;
  }
  if (g_rcpc && (insn & 0x3ffffc00u) == 0x38bfc000u)
    return ldapr(m, insn);
  if (g_address_pac && address_pac(m, insn)) {
    count_trap(g_trap_paca);
    if (!has_plain) {
      paca_why = loader::in_pacga_keep(m.pc) ? "keep_np"
               : loader::in_shared_cache_exec(m.pc) ? "cache_np"
               : "no_plain";
    } else if (!paca_why) {
      paca_why = "unknown";
    }
    record_paca_miss(m.pc, insn, paca_why, ranges_n);
    return true;
  }
  return rewritten_meanwhile(m.pc);
}

}  // namespace idroid::isa_compat
