/* Native block hook: the emulated clock.
 *
 * Unicorn calls a block hook before every translation block. Doing that
 * in Python costs far more than emulating the block, so this hook only
 * counts blocks (the emulator's time base) and stops emulation when the
 * Python side has work: a timer or device event is due (deadline), an
 * interrupt can be taken (pending has a bit that is clear in CPSR), or a
 * block keeps re-entering itself (a stuck loop). emu.py registers it with
 * uc_hook_add through ctypes and shares struct clock with it; Unicorn's
 * uc_emu_stop and uc_reg_read are passed in as pointers, so no Unicorn
 * headers are needed.
 *
 * counter_read answers the firmware's many reads of the time (delay loops)
 * from the same clock: the ms counter at 0x8100300c and the 32 kHz counter
 * at 0x81003004. It counts them for the report, as Machine._mmio_read does
 * for other registers, and hands the rest of the page on to counter.py.
 *
 * build: make
 */
#include <stdint.h>

typedef int (*emu_stop_fn)(void *uc);
typedef int (*reg_read_fn)(void *uc, int regid, void *value);

enum {
	STOP_DEADLINE = 1,
	STOP_IRQ = 2,
	STOP_SPIN = 4,
};

struct clock {
	uint64_t nblocks;      /* blocks executed (or skipped) so far */
	uint64_t deadline;     /* stop when nblocks reaches this */
	uint64_t last_addr;    /* address of the previous block */
	uint32_t pending;      /* CPSR.I if an IRQ is raised and enabled, CPSR.F if a FIQ is */
	uint32_t reason;       /* STOP_* bits since Python last cleared them */
	uint32_t spin;         /* times last_addr re-entered itself */
	uint32_t spin_limit;
	int32_t cpsr_id;
	uint32_t blocks_per_ms;
	emu_stop_fn emu_stop;
	reg_read_fn reg_read;
};

/* register offsets, as in counter.py */
enum {
	TICKS = 0x04,
	MS = 0x0c,
	COUNTED = 0x10,
};

typedef uint64_t (*mmio_read_fn)(void *uc, uint64_t offset, unsigned size, void *user);

struct counter_page {
	const struct clock *clock;
	mmio_read_fn read;     /* for what isn't a counter */
	uint32_t reads[COUNTED], first_pc[COUNTED], last_read[COUNTED];  /* per byte address */
	int32_t pc_id;
};

void clock_block_hook(void *uc, uint64_t addr, uint32_t size, struct clock *c) {
	uint32_t stop = 0;
	(void)size;
	c->nblocks++;
	if (addr == c->last_addr) {
		if (++c->spin == c->spin_limit)
			stop |= STOP_SPIN;
	} else {
		c->last_addr = addr;
		c->spin = 0;
	}
	if (c->nblocks >= c->deadline)
		stop |= STOP_DEADLINE;
	if (c->pending) {
		uint32_t cpsr = 0;
		c->reg_read(uc, c->cpsr_id, &cpsr);
		if (c->pending & ~cpsr)
			stop |= STOP_IRQ;
	}
	if (stop) {
		c->reason |= stop;
		c->emu_stop(uc);
	}
}

uint64_t counter_read(void *uc, uint64_t offset, unsigned size, void *user) {
	struct counter_page *p = user;
	const struct clock *c = p->clock;
	uint32_t off = (uint32_t)offset, word = off & ~3u, value;

	if (word == MS)
		value = (uint32_t)(c->nblocks / c->blocks_per_ms);
	else if (word == TICKS)
		value = (uint32_t)(c->nblocks * 32768 / (1000ull * c->blocks_per_ms));
	else
		return p->read(uc, offset, size, 0);
	value >>= 8 * (off & 3);
	if (size < 4)
		value &= (1u << 8 * size) - 1;
	if (!p->reads[off]++)
		c->reg_read(uc, p->pc_id, &p->first_pc[off]);
	p->last_read[off] = value;
	return value;
}
