/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "zygisk_next_api.h"

#include <android/dlext.h>
#include <android/log.h>
#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <sys/mman.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstring>

namespace {

constexpr char kLogTag[] = "HyperCeilerPadOS4";

// Target: com.miui.home 8.01.03.343 (versionCode 801030343) on Xiaomi Pad 8 Pro (piano)
constexpr std::array<uint8_t, 16> kTargetBuildId = {
    0x4f, 0x1b, 0xda, 0xed, 0xd0, 0x2a, 0xb1, 0x1a,
    0xfb, 0x2d, 0xd5, 0xed, 0x3b, 0x6d, 0x51, 0x39
};

// Patch 1: Default Home Screen (修改默认屏幕)
// _MiuiSettingConfigPageState._settingConfigPreference:
//   0x0148dc94: 0x14000002  b     +8
//   0x0148dc98: 0xaa0303e0  mov   x0, x3
//   0x0148dc9c: 0xf85e83a2  ldur  x2, [x29, #-0x18]
//   0x0148dca0: 0xb84e7001  ldur  w1, [x0, #0xe7]       ; DeviceConfig.isPad
//   0x0148dca4: 0x8b1c8021  add   x1, x1, x28, lsl #32  ; decompress Dart bool
//   0x0148dca8: 0xd27c0020  eor   x0, x1, #0x10         ; !isPad  <-- patch to add x0, x22, #0x20 (true)
//   0x0148dcac: 0xf81f03a0  stur  x0, [x29, #-0x10]
//   0x0148dcb0: 0xb8413041  ldur  w1, [x2, #0x13]
//   0x0148dcb4: 0x8b1c8021  add   x1, x1, x28, lsl #32
constexpr uintptr_t kDefaultScreenSeqVa = 0x0148dc94u;
constexpr size_t kDefaultScreenPatchIdx = 5;
constexpr uint32_t kDefaultScreenOrigWord = 0xd27c0020u; // eor x0, x1, #0x10
constexpr uint32_t kDefaultScreenNewWord  = 0x910082c0u; // add x0, x22, #0x20 (Dart true)

constexpr std::array<uint32_t, 9> kDefaultScreenExpected = {
    0x14000002u, 0xaa0303e0u, 0xf85e83a2u,
    0xb84e7001u, 0x8b1c8021u, kDefaultScreenOrigWord,
    0xf81f03a0u, 0xb8413041u, 0x8b1c8021u,
};

constexpr std::array<uint32_t, 9> kDefaultScreenPatched = {
    0x14000002u, 0xaa0303e0u, 0xf85e83a2u,
    0xb84e7001u, 0x8b1c8021u, kDefaultScreenNewWord,
    0xf81f03a0u, 0xb8413041u, 0x8b1c8021u,
};

// Patch 2: Recents Memory Info (最近任务展示内存信息)
// buildMemoryInfoWidget (FN 0x0149e080):
//   0x0149e540: 0xb84e7001  ldur  w1, [x0, #0xe7]       ; DeviceConfig.isPad
//   0x0149e544: 0x8b1c8021  add   x1, x1, x28, lsl #32  ; decompress Dart bool
//   0x0149e548: 0x362014a1  tbz   w1, #4, #0x149e7dc    ; if (isPad) return SizedBox.shrink() <-- NOP
//   0x0149e54c: 0xf9403f40  ldr   x0, [x26, #0x78]
//   0x0149e550: 0xf954e000  ldr   x0, [x0, #0x29c0]
//   0x0149e554: 0xf9402370  ldr   x16, [x27, #0x40]
//   0x0149e558: 0x6b10001f  cmp   w0, w16
//   0x0149e55c: 0x54000061  b.ne  #0x149e568
//   ...
//   0x0149e568: 0xb849b001  ldur  w1, [x0, #0x9b]       ; LauncherStateManager.recentsShowMemInfo
constexpr uintptr_t kMemInfoSeqVa = 0x0149e540u;
constexpr size_t kMemInfoPatchIdx = 2;
constexpr uint32_t kMemInfoOrigWord = 0x362014a1u; // tbz w1, #4, #0x149e7dc
constexpr uint32_t kMemInfoNewWord  = 0xd503201fu; // nop

constexpr std::array<uint32_t, 8> kMemInfoExpected = {
    0xb84e7001u, 0x8b1c8021u, kMemInfoOrigWord,
    0xf9403f40u, 0xf954e000u, 0xf9402370u,
    0x6b10001fu, 0x54000061u,
};

constexpr std::array<uint32_t, 8> kMemInfoPatched = {
    0xb84e7001u, 0x8b1c8021u, kMemInfoNewWord,
    0xf9403f40u, 0xf954e000u, 0xf9402370u,
    0x6b10001fu, 0x54000061u,
};

using LoaderDlopenFn = void *(*)(const char *, int, const void *);
using LoaderAndroidDlopenExtFn = void *(*)(const char *, int, const android_dlextinfo *, const void *);
using PltDlopenFn = void *(*)(const char *, int);
using PltAndroidDlopenExtFn = void *(*)(const char *, int, const android_dlextinfo *);
using PltMadviseFn = int (*)(void *, size_t, int);

const ZygiskNextAPI *g_api = nullptr;
LoaderDlopenFn g_loader_dlopen = nullptr;
LoaderAndroidDlopenExtFn g_loader_android_dlopen_ext = nullptr;
PltDlopenFn g_orig_plt_dlopen = nullptr;
PltAndroidDlopenExtFn g_orig_plt_android_dlopen_ext = nullptr;
PltMadviseFn g_orig_plt_madvise = nullptr;

std::atomic_bool g_patch_attempted{false};
std::atomic_bool g_madvise_hooked{false};

std::array<uintptr_t, 64> g_hooked_bases{};
size_t g_hooked_base_count = 0;

std::array<uintptr_t, 2> g_patched_pages{};
size_t g_patched_page_count = 0;
size_t g_page_size = 0;

thread_local bool g_in_dlopen_hook = false;

bool ends_with(const char *s, const char *suffix) {
    if (s == nullptr || suffix == nullptr) return false;
    const size_t sl = std::strlen(s);
    const size_t xl = std::strlen(suffix);
    if (sl < xl) return false;
    return std::strcmp(s + sl - xl, suffix) == 0;
}

bool is_libapp_name(const char *name) {
    if (name == nullptr) return false;
    const char *slash = std::strrchr(name, '/');
    const char *base = (slash == nullptr) ? name : slash + 1;
    if (std::strcmp(base, "libapp.so") == 0) return true;
    return std::strstr(name, "!/lib/arm64-v8a/libapp.so") != nullptr;
}

bool is_skip_elf(const char *name) {
    if (name == nullptr || name[0] == '\0') return false;
    return ends_with(name, "/linker64") ||
           ends_with(name, "/linker") ||
           ends_with(name, "ld-android.so") ||
           ends_with(name, "/libc.so") ||
           ends_with(name, "/libdl.so") ||
           ends_with(name, "/libm.so") ||
           ends_with(name, "/liblog.so") ||
           ends_with(name, "/libzygisk.so");
}

bool is_loader_chain_elf(const char *name) {
    if (name == nullptr) return false;
    if (name[0] == '\0') return true; // main executable (hyos_spawner)
    return std::strstr(name, "hyos_spawner") != nullptr ||
           std::strstr(name, "libloading") != nullptr ||
           std::strstr(name, "libapp_launcher") != nullptr ||
           std::strstr(name, "hyper_os_flutter") != nullptr ||
           std::strstr(name, "libhyper_os_") != nullptr;
}

bool is_base_hooked(uintptr_t base) {
    for (size_t i = 0; i < g_hooked_base_count; ++i) {
        if (g_hooked_bases[i] == base) return true;
    }
    return false;
}

void record_base_hooked(uintptr_t base) {
    if (g_hooked_base_count < g_hooked_bases.size()) {
        g_hooked_bases[g_hooked_base_count++] = base;
    }
}

void record_patched_page(uintptr_t page, size_t ps) {
    if (g_page_size == 0) g_page_size = ps;
    for (size_t i = 0; i < g_patched_page_count; ++i) {
        if (g_patched_pages[i] == page) return;
    }
    if (g_patched_page_count < g_patched_pages.size()) {
        g_patched_pages[g_patched_page_count++] = page;
    }
}

bool contains_self_module(const struct dl_phdr_info *info) {
    const auto self_addr = reinterpret_cast<uintptr_t>(&zn_module);
    for (Elf64_Half i = 0; i < info->dlpi_phnum; ++i) {
        const Elf64_Phdr &ph = info->dlpi_phdr[i];
        if (ph.p_type != PT_LOAD) continue;
        const uintptr_t start = static_cast<uintptr_t>(info->dlpi_addr) + static_cast<uintptr_t>(ph.p_vaddr);
        const uintptr_t end = start + static_cast<uintptr_t>(ph.p_memsz);
        if (self_addr >= start && self_addr < end) return true;
    }
    return false;
}

uintptr_t find_elf_header_base(const struct dl_phdr_info *info) {
    for (Elf64_Half i = 0; i < info->dlpi_phnum; ++i) {
        const Elf64_Phdr &ph = info->dlpi_phdr[i];
        if (ph.p_type == PT_LOAD && ph.p_offset == 0) {
            return static_cast<uintptr_t>(info->dlpi_addr) + static_cast<uintptr_t>(ph.p_vaddr);
        }
    }
    return 0;
}

bool match_gnu_build_id(const uint8_t *data, size_t size) {
    size_t pos = 0;
    while (pos + sizeof(Elf64_Nhdr) <= size) {
        Elf64_Nhdr nhdr{};
        std::memcpy(&nhdr, data + pos, sizeof(nhdr));
        pos += sizeof(nhdr);

        const size_t name_aligned = (static_cast<size_t>(nhdr.n_namesz) + 3u) & ~size_t(3u);
        const size_t desc_aligned = (static_cast<size_t>(nhdr.n_descsz) + 3u) & ~size_t(3u);
        if (name_aligned > size - pos) break;
        const uint8_t *name_ptr = data + pos;
        pos += name_aligned;

        if (desc_aligned > size - pos) break;
        const uint8_t *desc_ptr = data + pos;
        pos += desc_aligned;

        if (nhdr.n_type == NT_GNU_BUILD_ID && nhdr.n_namesz == 4 &&
            std::memcmp(name_ptr, "GNU", 4) == 0 &&
            nhdr.n_descsz == kTargetBuildId.size() &&
            std::memcmp(desc_ptr, kTargetBuildId.data(), kTargetBuildId.size()) == 0) {
            return true;
        }
    }
    return false;
}

struct LibAppInfo {
    bool found = false;
    bool build_id_match = false;
    uintptr_t base = 0;
    uintptr_t rx_begin = 0;
    uintptr_t rx_end = 0;
};

int iterate_libapp_cb(struct dl_phdr_info *info, size_t, void *data) {
    if (info == nullptr || info->dlpi_name == nullptr || info->dlpi_phdr == nullptr) return 0;
    if (!is_libapp_name(info->dlpi_name)) return 0;

    auto *out = static_cast<LibAppInfo *>(data);
    out->found = true;
    out->base = static_cast<uintptr_t>(info->dlpi_addr);

    for (Elf64_Half i = 0; i < info->dlpi_phnum; ++i) {
        const Elf64_Phdr &ph = info->dlpi_phdr[i];
        if (ph.p_type == PT_LOAD && (ph.p_flags & PF_X) != 0 && (ph.p_flags & PF_R) != 0 && ph.p_filesz > 0) {
            if (out->rx_begin == 0) {
                out->rx_begin = out->base + static_cast<uintptr_t>(ph.p_vaddr);
                out->rx_end = out->rx_begin + static_cast<uintptr_t>(ph.p_filesz);
            }
        } else if (ph.p_type == PT_NOTE && ph.p_filesz >= sizeof(Elf64_Nhdr)) {
            const auto *note_ptr = reinterpret_cast<const uint8_t *>(out->base + static_cast<uintptr_t>(ph.p_vaddr));
            if (match_gnu_build_id(note_ptr, static_cast<size_t>(ph.p_filesz))) {
                out->build_id_match = true;
            }
        }
    }
    return 1;
}

int hooked_plt_madvise(void *addr, size_t length, int advice) {
    if ((advice == MADV_DONTNEED || advice == MADV_FREE) && length > 0 && g_page_size > 0) {
        const auto start = reinterpret_cast<uintptr_t>(addr);
        const uintptr_t end = (start + length >= start) ? (start + length) : ~uintptr_t(0);
        for (size_t i = 0; i < g_patched_page_count; ++i) {
            const uintptr_t p_start = g_patched_pages[i];
            if (p_start == 0) continue;
            const uintptr_t p_end = p_start + g_page_size;
            if (start < p_end && end > p_start) {
                return 0; // Preserve patched CoW page
            }
        }
    }
    if (g_orig_plt_madvise != nullptr) {
        return g_orig_plt_madvise(addr, length, advice);
    }
    return madvise(addr, length, advice);
}

int hook_flutter_madvise_cb(struct dl_phdr_info *info, size_t, void *) {
    if (info == nullptr || info->dlpi_name == nullptr || info->dlpi_phdr == nullptr) return 0;
    if (std::strstr(info->dlpi_name, "hyper_os_flutter") == nullptr) return 0;
    if (contains_self_module(info)) return 0;

    const uintptr_t elf_base = find_elf_header_base(info);
    if (elf_base == 0) return 0;
    if (std::memcmp(reinterpret_cast<const void *>(elf_base), ELFMAG, SELFMAG) != 0) return 0;

    void *orig = nullptr;
    const int rc = g_api->pltHook(reinterpret_cast<void *>(elf_base), "madvise",
                                  reinterpret_cast<void *>(hooked_plt_madvise), &orig);
    if (rc == ZN_SUCCESS) {
        if (orig != nullptr && orig != reinterpret_cast<void *>(hooked_plt_madvise)) {
            g_orig_plt_madvise = reinterpret_cast<PltMadviseFn>(orig);
        }
        g_madvise_hooked.store(true, std::memory_order_release);
        __android_log_print(ANDROID_LOG_INFO, kLogTag,
                            "Hooked madvise PLT on %s (base=%p)", info->dlpi_name,
                            reinterpret_cast<void *>(elf_base));
    }
    return 1;
}

void write_insn_patch(const char *label, const LibAppInfo &info,
                      uintptr_t patch_addr, uint32_t expected_word, uint32_t new_word,
                      const char *mode) {
    const long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "[%s] Invalid page size: %ld", label, ps);
        return;
    }
    const auto page_size = static_cast<size_t>(ps);
    const uintptr_t page = patch_addr & ~(static_cast<uintptr_t>(page_size) - 1u);

    if (mprotect(reinterpret_cast<void *>(page), page_size,
                 PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag,
                            "[%s] mprotect(RWX) failed at %p: errno=%d (%s)",
                            label, reinterpret_cast<void *>(page), errno, std::strerror(errno));
        return;
    }

    const uint32_t current = *reinterpret_cast<const uint32_t *>(patch_addr);
    bool wrote = false;
    if (current == expected_word) {
        *reinterpret_cast<volatile uint32_t *>(patch_addr) = new_word;
        __builtin___clear_cache(reinterpret_cast<char *>(patch_addr),
                                reinterpret_cast<char *>(patch_addr + sizeof(uint32_t)));
        wrote = (*reinterpret_cast<const uint32_t *>(patch_addr) == new_word);
    }

    const int restore_rc = mprotect(reinterpret_cast<void *>(page), page_size,
                                    PROT_READ | PROT_EXEC);
    if (restore_rc != 0) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag,
                            "[%s] mprotect(RX) restore failed at %p: errno=%d (%s)",
                            label, reinterpret_cast<void *>(page), errno, std::strerror(errno));
    }

    if (wrote) {
        record_patched_page(page, page_size);
        __android_log_print(ANDROID_LOG_INFO, kLogTag,
                            "[%s] Patched! mode=%s base=%p addr=%p (va=0x%lx) %08x->%08x",
                            label, mode,
                            reinterpret_cast<void *>(info.base),
                            reinterpret_cast<void *>(patch_addr),
                            static_cast<unsigned long>(patch_addr - info.base),
                            current, new_word);
    } else {
        __android_log_print(ANDROID_LOG_WARN, kLogTag,
                            "[%s] Patch skipped/verify failed at %p (current=%08x expected=%08x)",
                            label, reinterpret_cast<void *>(patch_addr), current, expected_word);
    }
}

void apply_default_screen_patch(const LibAppInfo &info) {
    constexpr const char *kLabel = "DefaultScreen";
    constexpr size_t kSeqBytes = sizeof(kDefaultScreenExpected);
    if (info.rx_end - info.rx_begin < kSeqBytes) return;

    const long ps = sysconf(_SC_PAGESIZE);
    const size_t page_size = (ps > 0) ? static_cast<size_t>(ps) : 16384u;

    uintptr_t patch_addr = 0;
    const char *mode = nullptr;

    if (info.build_id_match) {
        const uintptr_t cand = info.base + kDefaultScreenSeqVa;
        if (cand >= info.rx_begin && cand <= info.rx_end - kSeqBytes) {
            if (std::memcmp(reinterpret_cast<const void *>(cand), kDefaultScreenExpected.data(), kSeqBytes) == 0) {
                patch_addr = cand + kDefaultScreenPatchIdx * sizeof(uint32_t);
                mode = "fast-buildid";
            } else if (std::memcmp(reinterpret_cast<const void *>(cand), kDefaultScreenPatched.data(), kSeqBytes) == 0) {
                const uintptr_t existing = cand + kDefaultScreenPatchIdx * sizeof(uint32_t);
                record_patched_page(existing & ~(static_cast<uintptr_t>(page_size) - 1u), page_size);
                __android_log_print(ANDROID_LOG_INFO, kLogTag, "[%s] Already patched (fast-buildid)", kLabel);
                return;
            }
        }
    }

    if (patch_addr == 0) {
        size_t matches = 0;
        size_t already_matches = 0;
        uintptr_t matched_seq = 0;
        uintptr_t already_seq = 0;
        const uintptr_t start = (info.rx_begin + 3u) & ~uintptr_t(3u);
        const uintptr_t limit = info.rx_end - kSeqBytes;
        for (uintptr_t p = start; p <= limit; p += 4) {
            if (std::memcmp(reinterpret_cast<const void *>(p), kDefaultScreenExpected.data(), kSeqBytes) == 0) {
                ++matches;
                matched_seq = p;
                if (matches > 1) break;
            } else if (std::memcmp(reinterpret_cast<const void *>(p), kDefaultScreenPatched.data(), kSeqBytes) == 0) {
                ++already_matches;
                already_seq = p;
            }
        }
        if (matches == 1) {
            patch_addr = matched_seq + kDefaultScreenPatchIdx * sizeof(uint32_t);
            mode = info.build_id_match ? "sig-fallback-same-id" : "sig-fallback-ota";
        } else if (matches == 0 && already_matches == 1) {
            const uintptr_t existing = already_seq + kDefaultScreenPatchIdx * sizeof(uint32_t);
            record_patched_page(existing & ~(static_cast<uintptr_t>(page_size) - 1u), page_size);
            __android_log_print(ANDROID_LOG_INFO, kLogTag, "[%s] Already patched (sig-fallback)", kLabel);
            return;
        } else {
            __android_log_print(ANDROID_LOG_WARN, kLogTag,
                                "[%s] Fail-closed: build_id_match=%d matches=%zu already=%zu base=%p",
                                kLabel, info.build_id_match ? 1 : 0, matches, already_matches,
                                reinterpret_cast<void *>(info.base));
            return;
        }
    }

    write_insn_patch(kLabel, info, patch_addr, kDefaultScreenOrigWord, kDefaultScreenNewWord, mode);
}

void apply_mem_info_patch(const LibAppInfo &info) {
    constexpr const char *kLabel = "RecentsMemInfo";
    constexpr size_t kSeqBytes = sizeof(kMemInfoExpected);
    if (info.rx_end - info.rx_begin < 13u * sizeof(uint32_t)) return;

    const long ps = sysconf(_SC_PAGESIZE);
    const size_t page_size = (ps > 0) ? static_cast<size_t>(ps) : 16384u;

    uintptr_t patch_addr = 0;
    uint32_t orig_word = kMemInfoOrigWord;
    const char *mode = nullptr;

    if (info.build_id_match) {
        const uintptr_t cand = info.base + kMemInfoSeqVa;
        if (cand >= info.rx_begin && cand <= info.rx_end - kSeqBytes) {
            if (std::memcmp(reinterpret_cast<const void *>(cand), kMemInfoExpected.data(), kSeqBytes) == 0) {
                patch_addr = cand + kMemInfoPatchIdx * sizeof(uint32_t);
                mode = "fast-buildid";
            } else if (std::memcmp(reinterpret_cast<const void *>(cand), kMemInfoPatched.data(), kSeqBytes) == 0) {
                const uintptr_t existing = cand + kMemInfoPatchIdx * sizeof(uint32_t);
                record_patched_page(existing & ~(static_cast<uintptr_t>(page_size) - 1u), page_size);
                __android_log_print(ANDROID_LOG_INFO, kLogTag, "[%s] Already patched (fast-buildid)", kLabel);
                return;
            }
        }
    }

    if (patch_addr == 0) {
        size_t matches = 0;
        uintptr_t matched_seq = 0;
        uint32_t matched_orig = 0;
        const uintptr_t start = (info.rx_begin + 3u) & ~uintptr_t(3u);
        const uintptr_t limit = info.rx_end - 13u * sizeof(uint32_t);
        for (uintptr_t p = start; p <= limit; p += 4) {
            const auto *w = reinterpret_cast<const uint32_t *>(p);
            if (w[0] != 0xb84e7001u || w[1] != 0x8b1c8021u) continue;
            if ((w[2] & 0xfff8001fu) != 0x36200001u) continue;
            bool reads_mem_info = false;
            for (size_t k = 8; k <= 12; ++k) {
                if (w[k] == 0xb849b001u) {
                    reads_mem_info = true;
                    break;
                }
            }
            if (!reads_mem_info) continue;
            ++matches;
            matched_seq = p;
            matched_orig = w[2];
            if (matches > 1) break;
        }
        if (matches == 1) {
            patch_addr = matched_seq + kMemInfoPatchIdx * sizeof(uint32_t);
            orig_word = matched_orig;
            mode = info.build_id_match ? "sig-fallback-same-id" : "sig-fallback-ota";
        } else {
            __android_log_print(ANDROID_LOG_WARN, kLogTag,
                                "[%s] Fail-closed: build_id_match=%d matches=%zu base=%p",
                                kLabel, info.build_id_match ? 1 : 0, matches,
                                reinterpret_cast<void *>(info.base));
            return;
        }
    }

    write_insn_patch(kLabel, info, patch_addr, orig_word, kMemInfoNewWord, mode);
}

void try_patch_libapp(const LibAppInfo &info) {
    bool expected = false;
    if (!g_patch_attempted.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
        return;
    }

    apply_default_screen_patch(info);
    apply_mem_info_patch(info);

    if (g_patched_page_count > 0 && !g_madvise_hooked.load(std::memory_order_acquire)) {
        dl_iterate_phdr(hook_flutter_madvise_cb, nullptr);
    }
}

void refresh_plt_hooks_and_try_patch();

void *hooked_plt_dlopen(const char *filename, int flags) {
    const void *caller = __builtin_return_address(0);
    void *handle = nullptr;
    if (g_loader_dlopen != nullptr) {
        handle = g_loader_dlopen(filename, flags, caller);
    } else if (g_orig_plt_dlopen != nullptr) {
        handle = g_orig_plt_dlopen(filename, flags);
    } else {
        handle = dlopen(filename, flags);
    }

    const int saved_errno = errno;
    if (handle != nullptr && !g_patch_attempted.load(std::memory_order_acquire) && !g_in_dlopen_hook) {
        g_in_dlopen_hook = true;
        refresh_plt_hooks_and_try_patch();
        g_in_dlopen_hook = false;
    }
    errno = saved_errno;
    return handle;
}

void *hooked_plt_android_dlopen_ext(const char *filename, int flags, const android_dlextinfo *extinfo) {
    const void *caller = __builtin_return_address(0);
    void *handle = nullptr;
    if (g_loader_android_dlopen_ext != nullptr) {
        handle = g_loader_android_dlopen_ext(filename, flags, extinfo, caller);
    } else if (g_orig_plt_android_dlopen_ext != nullptr) {
        handle = g_orig_plt_android_dlopen_ext(filename, flags, extinfo);
    } else {
        handle = android_dlopen_ext(filename, flags, extinfo);
    }

    const int saved_errno = errno;
    if (handle != nullptr && !g_patch_attempted.load(std::memory_order_acquire) && !g_in_dlopen_hook) {
        g_in_dlopen_hook = true;
        refresh_plt_hooks_and_try_patch();
        g_in_dlopen_hook = false;
    }
    errno = saved_errno;
    return handle;
}

int install_plt_hooks_cb(struct dl_phdr_info *info, size_t, void *) {
    if (info == nullptr || info->dlpi_name == nullptr || info->dlpi_phdr == nullptr) return 0;
    if (is_skip_elf(info->dlpi_name)) return 0;
    if (!is_loader_chain_elf(info->dlpi_name)) return 0;
    if (contains_self_module(info)) return 0;

    const uintptr_t elf_base = find_elf_header_base(info);
    if (elf_base == 0 || is_base_hooked(elf_base)) return 0;
    if (std::memcmp(reinterpret_cast<const void *>(elf_base), ELFMAG, SELFMAG) != 0) return 0;

    record_base_hooked(elf_base);

    void *orig_dlopen = nullptr;
    const int rc_dl = g_api->pltHook(reinterpret_cast<void *>(elf_base), "dlopen",
                                     reinterpret_cast<void *>(hooked_plt_dlopen), &orig_dlopen);
    if (rc_dl == ZN_SUCCESS && orig_dlopen != nullptr &&
        orig_dlopen != reinterpret_cast<void *>(hooked_plt_dlopen) &&
        g_orig_plt_dlopen == nullptr) {
        g_orig_plt_dlopen = reinterpret_cast<PltDlopenFn>(orig_dlopen);
    }

    void *orig_ext = nullptr;
    const int rc_ext = g_api->pltHook(reinterpret_cast<void *>(elf_base), "android_dlopen_ext",
                                      reinterpret_cast<void *>(hooked_plt_android_dlopen_ext), &orig_ext);
    if (rc_ext == ZN_SUCCESS && orig_ext != nullptr &&
        orig_ext != reinterpret_cast<void *>(hooked_plt_android_dlopen_ext) &&
        g_orig_plt_android_dlopen_ext == nullptr) {
        g_orig_plt_android_dlopen_ext = reinterpret_cast<PltAndroidDlopenExtFn>(orig_ext);
    }

    if (rc_dl == ZN_SUCCESS || rc_ext == ZN_SUCCESS) {
        __android_log_print(ANDROID_LOG_INFO, kLogTag,
                            "PLT hooked %s (base=%p dlopen=%d ext=%d)",
                            info->dlpi_name[0] ? info->dlpi_name : "<main>",
                            reinterpret_cast<void *>(elf_base),
                            rc_dl == ZN_SUCCESS ? 1 : 0,
                            rc_ext == ZN_SUCCESS ? 1 : 0);
    }
    return 0;
}

void refresh_plt_hooks_and_try_patch() {
    if (g_api == nullptr || g_api->pltHook == nullptr) return;
    if (g_patch_attempted.load(std::memory_order_acquire)) return;

    LibAppInfo info{};
    dl_iterate_phdr(iterate_libapp_cb, &info);
    if (info.found && info.rx_begin != 0 && info.rx_end > info.rx_begin) {
        try_patch_libapp(info);
        return;
    }

    dl_iterate_phdr(install_plt_hooks_cb, nullptr);
}

void on_app_specialized(const ZnHyosAppSpecializeArgs *args) {
    if (args == nullptr || args->package_name == nullptr || args->process_name == nullptr) {
        return;
    }
    if (std::strcmp(args->package_name, "com.miui.home") != 0 ||
        std::strcmp(args->process_name, "com.miui.home") != 0) {
        return;
    }

    g_loader_dlopen = reinterpret_cast<LoaderDlopenFn>(dlsym(RTLD_DEFAULT, "__loader_dlopen"));
    g_loader_android_dlopen_ext =
        reinterpret_cast<LoaderAndroidDlopenExtFn>(dlsym(RTLD_DEFAULT, "__loader_android_dlopen_ext"));

    __android_log_print(ANDROID_LOG_INFO, kLogTag,
                        "com.miui.home specialized (loader_dlopen=%p loader_ext=%p)",
                        reinterpret_cast<void *>(g_loader_dlopen),
                        reinterpret_cast<void *>(g_loader_android_dlopen_ext));

    refresh_plt_hooks_and_try_patch();
}

const ZygiskNextHyosModule kHyosModule{ZYGISK_NEXT_HYOS_API_VERSION, on_app_specialized};

void module_loaded(void *, const ZygiskNextAPI *api) {
    if (api == nullptr || api->getRuntime == nullptr || api->pltHook == nullptr) {
        return;
    }

    const ZygiskNextRuntime *runtime = api->getRuntime();
    if (runtime == nullptr ||
        runtime->type != ZN_RUNTIME_HYOS ||
        runtime->api_version < ZYGISK_NEXT_HYOS_API_VERSION ||
        runtime->registerModule == nullptr) {
        return;
    }

    g_api = api;
    const int reg = runtime->registerModule(&kHyosModule);
    if (reg != ZN_SUCCESS) {
        __android_log_print(ANDROID_LOG_ERROR, kLogTag, "registerModule failed (rc=%d)", reg);
        return;
    }

    __android_log_print(ANDROID_LOG_INFO, kLogTag,
                        "Registered Hyos API 1 module (v1.2 zero-spawner-hook)");
}

} // namespace

extern "C" {
[[gnu::visibility("default"), gnu::used]]
ZygiskNextModule zn_module{ZYGISK_NEXT_API_VERSION, module_loaded};
}
