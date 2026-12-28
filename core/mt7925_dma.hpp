#pragma once
/* MT7925 bring-up over WFDMA: subsystem reset, the DMA rings and the transport for MCU commands and events, all
 * polled. Facts as in Linux mt76 (dma.c, mt792x_dma.c, mt7925/pci.c); not yet seen on this board. Every register
 * used lies in BAR0's fixed map. Host-tested against a fake card (tests/mt7925_dma_driver.cpp). */
#include "mt7925_core.hpp"

namespace malum::mt7925 {

/* DMA memory: below 4 GiB (the card masks to 32 bits), mapped uncached, so it is only touched in aligned words. */
struct Pool {
    volatile uint32_t *va;
    uint64_t pa;
    uint32_t size;
};
/* Frames into and out of the pool at `at` (a multiple of 8), eight bytes at a time; up to 7 more are touched. */
void pool_write(const Pool &pool, uint32_t at, const uint8_t *from, uint32_t len) noexcept;
void pool_read(const Pool &pool, uint32_t at, uint8_t *to, uint32_t len) noexcept;

/* Layout of the pool: descriptors in the first pages, then one buffer per descriptor. */
inline constexpr uint32_t kWmEntries = 4, kFwdlEntries = 16,
                          kRxEntries = 32; /* smaller than Linux's rings; the size is a register */
inline constexpr uint32_t kDescBytes = 16, kRingSpacing = 0x400;
inline constexpr uint32_t kWmBufBytes = 0x800, kFwdlBufBytes = 0x1000, kRxBufBytes = 0x800;
inline constexpr uint32_t kWmBufs = 0x4000, kFwdlBufs = 0x10000, kRxMcuBufs = 0x20000, kRxDataBufs = 0x30000;
inline constexpr uint32_t kPoolBytes = 0x40000; /* what every loader reserves */
/* A loader that reserves more says so at the start of the memory: kPoolMagic, then the size. Then the data ring and the frame
 * buffers move behind the first kPoolBytes and are large enough for block-ack windows of 64 frames. */
inline constexpr uint32_t kPoolLargeBytes = 0x100000;
inline constexpr uint64_t kPoolMagic = 0x3142414d44494d57ull;
inline constexpr uint32_t kRxLargeEntries = 128, kTxFramesMax = 128;
inline constexpr uint32_t kTxBufsLarge = 0x40000, kRxDataLarge = 0x80000;
/* How much of the DMA memory to use, from its first two words; `wanted`: the caller has use for more. */
uint32_t pool_bytes(uint64_t magic, uint64_t size, bool wanted) noexcept;
/* The data ring holds only descriptors of frames; the frames wait up to the event ring's buffers, across the
 * download ring's, which are idle once the firmware runs, until the card says it is done with them. */
inline constexpr uint32_t kTxdBufs = 0x6000, kTxdBufBytes = 0x100, kTxdEntries = 64;
inline constexpr uint32_t kTxBufs = 0xa000, kTxFrameBytes = 0x600, kTxFrames = 58;
static_assert(kWmBufs + kWmEntries * kWmBufBytes <= kTxdBufs &&
              kTxdBufs + kTxdEntries * kTxdBufBytes <= kTxBufs &&
              kTxBufs + kTxFrames * kTxFrameBytes <= kRxMcuBufs);

/* WFDMA0 and friends, as BAR0 offsets */
inline constexpr uint32_t kWfsysReset = 0x7c000140u, kWfsysResetB = 1u << 0, kWfsysInitDone = 1u << 4;
inline constexpr uint32_t kWfdmaRst = 0xd4100u, kRstLogic = 1u << 4, kRstDmashdl = 1u << 5;
inline constexpr uint32_t kHostIntEna = 0xd4204u, kGloCfg = 0xd4208u, kRstDtxPtr = 0xd420cu, kRstDrxPtr = 0xd4280u;
inline constexpr uint32_t kTxDmaEn = 1u << 0, kTxDmaBusy = 1u << 1, kRxDmaEn = 1u << 2, kRxDmaBusy = 1u << 3;
inline constexpr uint32_t kIntRxPri = 0xd4298u, kIntTxPri = 0xd429cu, kGloCfgExt0 = 0xd42b0u,
                          kGloCfgExt1 = 0xd42b4u, kDlyIntCfg = 0xd42f0u;
inline constexpr uint32_t kTxRingBase = 0xd4300u, kRxRingBase = 0xd4500u, kRingStride = 0x10u;
inline constexpr uint32_t kTxExtCtrl = 0xd4600u, kRxExtCtrl = 0xd4680u;
inline constexpr uint32_t kDummyCr = 0x02120u, kNeedReinit = 1u << 1;
inline constexpr uint32_t kDmashdlControl = 0xd6004u, kDmashdlBypass = 1u << 28;
inline constexpr uint32_t kPcieMacPm = 0x10194u, kL0sDisable = 1u << 8;
inline constexpr uint32_t kTxqBand0 = 0, kTxqMcuWm = 15, kTxqFwdl = 16, kRxqMcu = 0, kRxqData = 2;

/* descriptor words: buf0, ctrl, buf1, info */
inline constexpr uint32_t kCtrlDmaDone = 1u << 31, kCtrlLastSec0 = 1u << 30;
inline constexpr uint32_t ctrl_len0(uint32_t len) noexcept { return (len & 0x3fffu) << 16; }
inline constexpr uint32_t ctrl_get_len0(uint32_t ctrl) noexcept { return (ctrl >> 16) & 0x3fffu; }

struct Ring {
    uint32_t regs, desc, bufs, buf_bytes, entries, index; /* offsets: regs in BAR0, desc and bufs in the pool */
};

/* Buffers for one command and one frame at a time: the card has one user. On the heap in the kext, whose static
 * memory is small. */
inline constexpr uint32_t kUniMax = 1600, kEthBytes = 1514; /* payload of one command; an Ethernet frame */
struct Work {
    uint8_t event[kRxBufBytes], cmd[kUniMax], answer[256], frame[kRxBufBytes], eth[kEthBytes],
        air[kTxFrameBytes]; /* an access point's frame to all */
};

/* Where the card is: its rules for the world, or for a country whose channels this driver knows. */
enum class Country : uint8_t { kWorld, kGermany };
constexpr const char *country_code(Country c) noexcept {
    return c == Country::kGermany ? "DE" : "00";
}
/* The world for every name but "DE". */
constexpr Country country_from(const char *name) noexcept {
    return name[0] == 'D' && name[1] == 'E' && !name[2] ? Country::kGermany : Country::kWorld;
}

struct Dev {
    Io io;
    Work *work;
    Pool pool;
    Ring wm, fwdl, data_tx, rx_mcu, rx_data;
    uint8_t seq, scan_seq;
    /* what arrives while a command waits for its answer; it may not send commands itself. Null: dropped */
    void (*stray)(void *context, const uint8_t *buf, uint32_t len);
    void *stray_context;
    /* While a command waits: takes one data frame off its ring, false if it took none. A full data ring also holds
     * up the event ring, and with it the answer. Null: the frames wait. */
    bool (*spill)(void *context);
    Country country;             /* whose rules the card was given (load_clc) */
    uint32_t tx_frames, tx_bufs; /* data frames the card can hold at once, and where; set by dma_start */
};

/* Resets the Wi-Fi subsystem and waits for it to come back (Linux mt792x_wfsys_reset). */
Err wfsys_reset(const Io &io) noexcept;

/* Stops DMA, programs the rings and enables the engine, interrupts off. The caller has turned bus mastering on. */
Err dma_start(Dev &dev) noexcept;
/* Disables both directions and waits for the engine to go idle. */
Err dma_stop(const Io &io) noexcept;

/* Queues head and body as one buffer without waiting; kNoBuffer while ring_ready() is false. */
bool ring_ready(const Dev &dev, const Ring &ring) noexcept;
Err ring_post(Dev &dev, Ring &ring, const void *head, uint32_t head_len, const void *body,
              uint32_t len) noexcept;

/* One buffer of `head` (may be 0 long) followed by `len` bytes of `body` on the ring, then waits until the card has
 * taken it. */
Err ring_send(Dev &dev, Ring &ring, const void *head, uint32_t head_len, const void *body, uint32_t len) noexcept;

/* The next received buffer of the MCU ring into `out` (at most `cap` bytes), `len` its length. */
Err ring_receive(Dev &dev, Ring &ring, uint8_t *out, uint32_t cap, uint32_t &len, uint32_t timeout_us) noexcept;
/* The same in two steps, without waiting: false if nothing is there, and the buffer goes back to the card. */
bool ring_peek(const Dev &dev, const Ring &ring, uint8_t *out, uint32_t cap, uint32_t &len) noexcept;
void ring_release(Dev &dev, Ring &ring) noexcept;

} // namespace malum::mt7925
