//
//  krw.m
//  Cyanide
//
//  Created by seo on 3/24/26.
//

#ifndef krw_m
#define krw_m

#import <stdint.h>
#import <stdbool.h>
#import "offsets.h"

#define BIT(b)           (1ULL << (b))
#define ONES(x)          (BIT((x))-1)
#define PTR_MASK         ONES(64-t1sz_boot)
#define PAC_MASK         (~PTR_MASK)
#define SIGN(p)          ((p) & BIT(55))
#define UNSIGN_PTR(p)    (SIGN(p) ? ((p) | PAC_MASK) : ((p) & ~PAC_MASK))

bool is_kaddr_valid(uint64_t addr);

// Cheap zone-pointer CANDIDATE filter, not a heap/mapping proof. The A-series
// range preserves the existing pre-filter. M-series zone maps slide per boot
// (issue #25 contains bases in both 0xfffffe10... and 0xfffffe1d...), so a
// fixed subrange would reject valid PCBs. Accept the canonical M-series kernel
// window instead; kernel text or metadata can pass this filter too.
//
// After KRW is available, kaddr_is_mapped() is the authoritative dereference
// guard. The early OOB path runs before KRW/ksafe exists, so it uses this only
// together with its process-marker, gencnt, linkage and multi-slot PCB checks.
static inline bool is_kheap_candidate(uint64_t addr) {
    if ((addr & 0xF) != 0) return false;
    uint64_t band32 = addr >> 32;
    bool aSeries = band32 >= 0xFFFFFFC0ULL && band32 <= 0xFFFFFFEFULL;
    bool mSeries = (addr >> 40) == 0xFFFFFEULL;
    return aSeries || mSeries;
}

void kreadbuf(uint64_t addr, void *buf, uint64_t len);
void kwritebuf(uint64_t addr, const void *buf, uint64_t len);
uint16_t kread16(uint64_t kaddr);
uint32_t kread32(uint64_t kaddr);
uint64_t kread64(uint64_t kaddr);
void kwrite8(uint64_t kaddr, uint8_t val);
void kwrite16(uint64_t kaddr, uint16_t val);
void kwrite32(uint64_t kaddr, uint32_t val);
void kwrite64(uint64_t kaddr, uint64_t val);

// Adjust a 32-bit counter in a structure the kernel is using concurrently.
// Declines to write (returns false) if the field will not hold still.
bool kadjust32_stable(uint64_t kaddr, int32_t delta, uint32_t *outOld, uint32_t *outNew);
void kadjust32_report(const char *tag);
void khexdump(uint64_t addr, size_t size);
uint64_t kread_ptr(uint64_t va);
uint64_t kread_smrptr(uint64_t va);
// Returns false if any fragment's read or write failed (nothing more is
// written after a failure; already-written fragments stay written).
bool kwrite_zone_element(uint64_t dst, const void *src, uint64_t len);

// Batched composite KRW (round 13): one krwLock hold + one final repark for a
// tight op sequence (e.g. an allproc walk), instead of the round-9 per-op
// repark. Nestable per-thread. krw_batch_begin() may fail (sockets dead) —
// the caller then runs un-batched and each op locks per-op as before. NEVER
// call kexploit_krw_ready()/park/reattach/detach inside a batch (they take
// krwLock themselves and would deadlock); reads/writes only.
bool krw_batch_begin(void);
void krw_batch_end(void);

// --- Terminus API types (from terminus/sources/krw/krw.h) ---

#ifdef __OBJC__
#import <Foundation/Foundation.h>

#ifndef KRW_TERMINUS_API_TYPES
#define KRW_TERMINUS_API_TYPES
typedef void (^krw_log_block_t)(NSString *line);

typedef NS_ENUM(NSInteger, KRWStatus) {
    KRWStatusOK = 0,
    KRWStatusSlideStaged = 1,
    KRWStatusNotReady = -1,
    KRWStatusInvalidArgument = -2,
    KRWStatusOutOfRange = -3,
    KRWStatusPrimitiveFailed = -4,
    KRWStatusVerificationFailed = -5,
};

typedef NS_OPTIONS(uint64_t, KRWCapabilities) {
    KRWCapabilityBootKCRead = 1ULL << 0,
    KRWCapabilityBootKCWrite = 1ULL << 1,
    KRWCapabilityUnalignedBufferIO = 1ULL << 2,
    KRWCapabilityExactRelayRestore = 1ULL << 3,
    KRWCapabilityTransientZeroWrite = 1ULL << 4,
    KRWCapabilityArbitraryMappedRead = 1ULL << 5,
    KRWCapabilityArbitraryMappedWrite = 1ULL << 6,
    KRWCapabilityCrossQwordIO = 1ULL << 7,
    KRWCapabilityCrossPageIO = 1ULL << 8,
    KRWCapabilityNeighborPreserving = 1ULL << 9,
    KRWCapabilityNoTargetZero = 1ULL << 10,
    KRWCapabilityPersistentLifecycle = 1ULL << 11,
};

typedef struct {
    uint64_t kernelSlide;
    uint64_t kernelBase;
    uint64_t readableBase;
    uint64_t readableSize;
    uint64_t capabilities;
    size_t primitiveReadSize;
    size_t sourceGuardSize;
    size_t bulkReadWindowSize;
    uint64_t reversibleScratchBase;
    size_t reversibleScratchSize;
} KRWInfo;

FOUNDATION_EXPORT int krw_init(krw_log_block_t _Nullable logger);
FOUNDATION_EXPORT int krw_deinit(void);
FOUNDATION_EXPORT int krw_kreadbuf(uint64_t kaddr, void *output, size_t size);
FOUNDATION_EXPORT int krw_kread_bulk_session_begin(void);
FOUNDATION_EXPORT int krw_kread_bulk_session_end(void);
FOUNDATION_EXPORT int krw_kwrite64_observed(uint64_t kaddr, uint64_t value);
FOUNDATION_EXPORT int krw_kmax64(uint64_t kaddr, uint64_t value);
FOUNDATION_EXPORT int krw_kzero64(uint64_t kaddr);
FOUNDATION_EXPORT int krw_kwrite64_exact(uint64_t kaddr, uint64_t value);
FOUNDATION_EXPORT int krw_transport_quiesce(uint32_t timeout_ms);
FOUNDATION_EXPORT int krw_kwritebuf(uint64_t kaddr, const void *input, size_t size);
FOUNDATION_EXPORT BOOL krw_is_ready(void);
FOUNDATION_EXPORT KRWInfo krw_info(void);
FOUNDATION_EXPORT NSString *krw_last_error(void);
FOUNDATION_EXPORT int krw_run_probe(void);
FOUNDATION_EXPORT int krw_run_bulk_probe(void);
#endif /* KRW_TERMINUS_API_TYPES */
#endif /* __OBJC__ */

#endif /* krw_m */
