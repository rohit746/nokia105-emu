/* Native recording hooks for tools/coverage.py and emu.py --calls.
 *
 * Combines blockclock.c's emulated clock with C-side recording of executed
 * blocks (Recorder._on_block), computed calls (calls.CallLog) and memory
 * reads (Recorder._on_read). Keeping the per-block and per-read loops in C
 * lets the coverage scenarios and extra runs run with the native counter page
 * and flash controller while matching the Python hooks' exact block counts,
 * executed blocks, reads and computed calls.
 *
 * Unicorn's uc_emu_stop and uc_reg_read are passed in as function pointers
 * (as in blockclock.c), so no Unicorn headers are needed.
 *
 * build: make
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef int (*emu_stop_fn)(void *uc);
typedef int (*reg_read_fn)(void *uc, int regid, void *value);
typedef int (*mem_read_fn)(void *uc, uint64_t address, void *bytes, size_t size);
typedef int (*check_computed_fn)(uint32_t site, uint32_t width, uint32_t thumb);
typedef void (*map_frames_fn)(void);

struct uc_arm_cp_reg {
	uint32_t cp;
	uint32_t is64;
	uint32_t sec;
	uint32_t crn;
	uint32_t crm;
	uint32_t opc1;
	uint32_t opc2;
	uint64_t val;
};

enum {
	STOP_DEADLINE = 1,
	STOP_IRQ = 2,
	STOP_SPIN = 4,
};

enum {
	PROG_MAIN = 0,
	PROG_BOOTROM = 1,
	PROG_BOOT1 = 2,
	PROG_IRAM = 3,
};

#define CPSR_T          0x20u
#define CPSR_I          0x80u
#define CPSR_MODE       0x1fu
#define BRANCH_RANGE    0x800
#define FIRST_STAGE_END 0x00010400u
#define FLASH_BASE      0x10000000u
#define PSRAM_BASE      0x04000000u
#define PSRAM_SIZE      0x00400000u
#define IRAM_BASE       0x40000000u
#define FRAME_COUNT     (PSRAM_SIZE >> 10)
#define MAX_DIRECT      32
#define READ_L1_SIZE    4096u
#define READ_L1_MASK    (READ_L1_SIZE - 1u)
#define BLOCK_L1_SIZE   2048u
#define BLOCK_L1_MASK   (BLOCK_L1_SIZE - 1u)

/* Same layout as struct clock in blockclock.c. */
struct clock {
	uint64_t nblocks;
	uint64_t deadline;
	uint64_t last_addr;
	uint32_t irq_pending;
	uint32_t reason;
	uint32_t spin;
	uint32_t spin_limit;
	int32_t cpsr_id;
	uint32_t blocks_per_ms;
	emu_stop_fn emu_stop;
	reg_read_fn reg_read;
	volatile uint32_t *counters;
	uint64_t next_ms;
	uint64_t next_tick;
};

struct rec_last {
	uint32_t addr;
	uint32_t end;
	uint32_t lr;
	uint8_t valid;
	uint8_t thumb;
	uint8_t lone;
	uint8_t called;
};

struct call_last {
	uint32_t start;
	uint32_t end;
	uint8_t valid;
	uint8_t prog;
	uint8_t thumb;
	uint8_t pad;
};

struct block_entry {
	uint32_t addr;
	uint32_t size;
	uint8_t prog;
	uint8_t thumb;
	uint8_t called;
	uint8_t used;
};

struct site_entry {
	uint32_t site;
	uint8_t prog;
	uint8_t thumb;
	uint8_t state;  /* 0 = empty, 1 = not computed, 2 = computed */
	uint8_t pad;
};

struct call_entry {
	uint32_t site;
	uint32_t target;
	uint64_t count;
	uint8_t from_prog;
	uint8_t from_thumb;
	uint8_t to_prog;
	uint8_t to_thumb;
	uint8_t used;
	uint8_t pad[3];
};

struct read_entry {
	uint32_t pc;
	uint32_t addr;
	uint8_t prog;
	uint8_t size;   /* 0 = empty */
	uint8_t pad[2];
};

_Static_assert(sizeof(struct block_entry) == 12, "block_entry size");
_Static_assert(sizeof(struct call_entry) == 24, "call_entry size");
_Static_assert(sizeof(struct read_entry) == 12, "read_entry size");

struct trace {
	struct clock *clock;
	uint32_t rom_at_zero;
	uint32_t first_stage;
	uint32_t flash_size;
	uint32_t skip_once;
	uint32_t skip_addr;
	uint32_t record_blocks;
	uint32_t record_calls;
	uint32_t record_reads;
	uint32_t oom;
	int32_t cpsr_id;
	int32_t lr_id;
	int32_t pc_id;
	int32_t cp_reg_id;
	int32_t r_ids[13];
	check_computed_fn check_computed;
	map_frames_fn map_frames;
	mem_read_fn mem_read;
	uint32_t paged_first;
	uint32_t paged_end;
	uint32_t frames_min_idx;
	uint32_t frames_max_idx;
	uint32_t n_direct;
	uint32_t direct_start[MAX_DIRECT];
	uint32_t direct_end[MAX_DIRECT];
	uint32_t frames[FRAME_COUNT];   /* 0 = none, 1 = unmapped, >= 0x1000 = virtual base */
	struct rec_last rec_last[32];
	struct call_last call_last[32];
	/* open-addressed hash tables (power-of-2 capacities) */
	struct block_entry *blocks;
	uint32_t blocks_cap;
	uint32_t blocks_len;
	struct site_entry *sites;
	uint32_t sites_cap;
	uint32_t sites_len;
	struct call_entry *calls;
	uint32_t calls_cap;
	uint32_t calls_len;
	struct read_entry *reads;
	uint32_t reads_cap;
	uint32_t reads_len;
	struct read_entry *read_l1;
	struct block_entry *block_l1;
};

static inline uint64_t mix64(uint64_t x) {
	x ^= x >> 30;
	x *= 0xbf58476d1ce4e5b9ull;
	x ^= x >> 27;
	x *= 0x94d049bb133111ebull;
	x ^= x >> 31;
	return x;
}

static inline uint8_t program_of(const struct trace *t, uint32_t addr) {
	if (t->rom_at_zero)
		return PROG_BOOTROM;
	if (t->first_stage)
		return addr < t->flash_size ? PROG_MAIN : PROG_BOOT1;
	return addr < IRAM_BASE ? PROG_MAIN : PROG_IRAM;
}

static inline uint8_t running(struct trace *t, uint32_t addr) {
	if (addr == FIRST_STAGE_END && !t->rom_at_zero)
		t->first_stage = 0;
	return program_of(t, addr);
}

static void update_counters(struct clock *c) {
	uint64_t n = c->nblocks, per_s = 1000ull * c->blocks_per_ms;
	if (n >= c->next_ms) {
		uint64_t ms = n / c->blocks_per_ms;
		c->counters[3] = (uint32_t)ms;
		c->next_ms = (ms + 1) * c->blocks_per_ms;
	}
	if (n >= c->next_tick) {
		uint64_t tick = n * 32768 / per_s;
		c->counters[1] = (uint32_t)tick;
		c->next_tick = ((tick + 1) * per_s + 32767) / 32768;
	}
}

/* --- blocks set --- */

static uint64_t block_hash(uint8_t prog, uint32_t addr, uint8_t thumb, uint32_t size, uint8_t called) {
	uint64_t k = ((uint64_t)addr << 32) ^ ((uint64_t)size << 8) ^
	             ((uint64_t)prog << 2) ^ ((uint64_t)thumb << 1) ^ called;
	return mix64(k);
}

static int blocks_grow(struct trace *t) {
	uint32_t new_cap = t->blocks_cap ? t->blocks_cap * 2 : 65536u;
	struct block_entry *tab = calloc(new_cap, sizeof(*tab));
	if (!tab) {
		t->oom = 1;
		return 0;
	}
	uint32_t mask = new_cap - 1;
	for (uint32_t i = 0; i < t->blocks_cap; i++) {
		struct block_entry e = t->blocks[i];
		if (!e.used)
			continue;
		uint32_t slot = (uint32_t)block_hash(e.prog, e.addr, e.thumb, e.size, e.called) & mask;
		while (tab[slot].used)
			slot = (slot + 1) & mask;
		tab[slot] = e;
	}
	free(t->blocks);
	t->blocks = tab;
	t->blocks_cap = new_cap;
	return 1;
}

static void blocks_add(struct trace *t, uint8_t prog, uint32_t addr, uint8_t thumb, uint32_t size, uint8_t called) {
	struct block_entry *l1 = t->block_l1;
	uint32_t l1_idx = ((addr >> 1) ^ (addr >> 12) ^ ((uint32_t)called << 10)) & BLOCK_L1_MASK;
	if (l1) {
		struct block_entry *c = &l1[l1_idx];
		if (c->used && c->addr == addr && c->size == size && c->prog == prog &&
		    c->thumb == thumb && c->called == called)
			return;
	} else {
		l1 = calloc(BLOCK_L1_SIZE, sizeof(*l1));
		if (!l1) {
			t->oom = 1;
			return;
		}
		t->block_l1 = l1;
	}
	if (t->blocks_len * 2 >= t->blocks_cap) {
		if (!blocks_grow(t))
			return;
	}
	uint32_t mask = t->blocks_cap - 1;
	uint32_t slot = (uint32_t)block_hash(prog, addr, thumb, size, called) & mask;
	for (;;) {
		struct block_entry *e = &t->blocks[slot];
		if (!e->used) {
			e->addr = addr;
			e->size = size;
			e->prog = prog;
			e->thumb = thumb;
			e->called = called;
			e->used = 1;
			t->blocks_len++;
			l1[l1_idx] = *e;
			return;
		}
		if (e->addr == addr && e->size == size && e->prog == prog &&
		    e->thumb == thumb && e->called == called) {
			l1[l1_idx] = *e;
			return;
		}
		slot = (slot + 1) & mask;
	}
}

/* --- computed-call site cache --- */

static uint64_t site_hash(uint8_t prog, uint32_t site, uint8_t thumb) {
	return mix64(((uint64_t)site << 8) | ((uint64_t)prog << 1) | thumb);
}

static int sites_grow(struct trace *t) {
	uint32_t new_cap = t->sites_cap ? t->sites_cap * 2 : 4096u;
	struct site_entry *tab = calloc(new_cap, sizeof(*tab));
	if (!tab) {
		t->oom = 1;
		return 0;
	}
	uint32_t mask = new_cap - 1;
	for (uint32_t i = 0; i < t->sites_cap; i++) {
		struct site_entry e = t->sites[i];
		if (!e.state)
			continue;
		uint32_t slot = (uint32_t)site_hash(e.prog, e.site, e.thumb) & mask;
		while (tab[slot].state)
			slot = (slot + 1) & mask;
		tab[slot] = e;
	}
	free(t->sites);
	t->sites = tab;
	t->sites_cap = new_cap;
	return 1;
}

static uint8_t site_lookup_or_check(struct trace *t, uint8_t prog, uint32_t site, uint32_t width, uint8_t thumb) {
	if (t->sites_len * 2 >= t->sites_cap) {
		if (!sites_grow(t))
			return 1;
	}
	uint32_t mask = t->sites_cap - 1;
	uint32_t slot = (uint32_t)site_hash(prog, site, thumb) & mask;
	for (;;) {
		struct site_entry *e = &t->sites[slot];
		if (!e->state) {
			int is_comp = t->check_computed ? t->check_computed(site, width, thumb) : 0;
			e->site = site;
			e->prog = prog;
			e->thumb = thumb;
			e->state = is_comp ? 2 : 1;
			t->sites_len++;
			return e->state;
		}
		if (e->site == site && e->prog == prog && e->thumb == thumb)
			return e->state;
		slot = (slot + 1) & mask;
	}
}

/* --- computed calls counter --- */

static uint64_t call_hash(uint8_t fp, uint32_t site, uint8_t ft, uint8_t tp, uint32_t target, uint8_t tt) {
	uint64_t k1 = ((uint64_t)site << 32) | target;
	uint64_t k2 = ((uint64_t)fp << 6) | ((uint64_t)ft << 5) | ((uint64_t)tp << 1) | tt;
	return mix64(k1 ^ mix64(k2));
}

static int calls_grow(struct trace *t) {
	uint32_t new_cap = t->calls_cap ? t->calls_cap * 2 : 4096u;
	struct call_entry *tab = calloc(new_cap, sizeof(*tab));
	if (!tab) {
		t->oom = 1;
		return 0;
	}
	uint32_t mask = new_cap - 1;
	for (uint32_t i = 0; i < t->calls_cap; i++) {
		struct call_entry e = t->calls[i];
		if (!e.used)
			continue;
		uint32_t slot = (uint32_t)call_hash(e.from_prog, e.site, e.from_thumb,
		                                    e.to_prog, e.target, e.to_thumb) & mask;
		while (tab[slot].used)
			slot = (slot + 1) & mask;
		tab[slot] = e;
	}
	free(t->calls);
	t->calls = tab;
	t->calls_cap = new_cap;
	return 1;
}

static void calls_inc(struct trace *t, uint8_t fp, uint32_t site, uint8_t ft,
                      uint8_t tp, uint32_t target, uint8_t tt) {
	if (t->calls_len * 2 >= t->calls_cap) {
		if (!calls_grow(t))
			return;
	}
	uint32_t mask = t->calls_cap - 1;
	uint32_t slot = (uint32_t)call_hash(fp, site, ft, tp, target, tt) & mask;
	for (;;) {
		struct call_entry *e = &t->calls[slot];
		if (!e->used) {
			e->site = site;
			e->target = target;
			e->count = 1;
			e->from_prog = fp;
			e->from_thumb = ft;
			e->to_prog = tp;
			e->to_thumb = tt;
			e->used = 1;
			t->calls_len++;
			return;
		}
		if (e->site == site && e->target == target && e->from_prog == fp &&
		    e->from_thumb == ft && e->to_prog == tp && e->to_thumb == tt) {
			e->count++;
			return;
		}
		slot = (slot + 1) & mask;
	}
}

/* --- memory reads set --- */

static uint64_t read_hash(uint8_t prog, uint32_t pc, uint32_t addr, uint8_t size) {
	uint64_t k = ((uint64_t)pc << 32) | addr;
	return mix64(k ^ (((uint64_t)prog << 8) | size));
}

static int reads_grow(struct trace *t) {
	uint32_t new_cap = t->reads_cap ? t->reads_cap * 2 : 131072u;
	struct read_entry *tab = calloc(new_cap, sizeof(*tab));
	if (!tab) {
		t->oom = 1;
		return 0;
	}
	uint32_t mask = new_cap - 1;
	for (uint32_t i = 0; i < t->reads_cap; i++) {
		struct read_entry e = t->reads[i];
		if (!e.size)
			continue;
		uint32_t slot = (uint32_t)read_hash(e.prog, e.pc, e.addr, e.size) & mask;
		while (tab[slot].size)
			slot = (slot + 1) & mask;
		tab[slot] = e;
	}
	free(t->reads);
	t->reads = tab;
	t->reads_cap = new_cap;
	return 1;
}

static void reads_add(struct trace *t, uint8_t prog, uint32_t pc, uint32_t addr, uint8_t size) {
	if (!size)
		return;
	struct read_entry *l1 = t->read_l1;
	uint32_t l1_idx = (pc ^ (pc >> 11) ^ (addr >> 2) ^ (addr >> 13)) & READ_L1_MASK;
	if (l1) {
		struct read_entry *c = &l1[l1_idx];
		if (c->size == size && c->pc == pc && c->addr == addr && c->prog == prog)
			return;
	} else {
		l1 = calloc(READ_L1_SIZE, sizeof(*l1));
		if (!l1) {
			t->oom = 1;
			return;
		}
		t->read_l1 = l1;
	}
	if (t->reads_len * 2 >= t->reads_cap) {
		if (!reads_grow(t))
			return;
	}
	uint32_t mask = t->reads_cap - 1;
	uint32_t slot = (uint32_t)read_hash(prog, pc, addr, size) & mask;
	for (;;) {
		struct read_entry *e = &t->reads[slot];
		if (!e->size) {
			e->pc = pc;
			e->addr = addr;
			e->prog = prog;
			e->size = size;
			t->reads_len++;
			l1[l1_idx] = *e;
			return;
		}
		if (e->pc == pc && e->addr == addr && e->prog == prog && e->size == size) {
			l1[l1_idx] = *e;
			return;
		}
		slot = (slot + 1) & mask;
	}
}

/* --- hooks --- */

static uint8_t record_block_called(struct trace *t, void *uc, uint8_t mode,
                                   uint32_t addr, uint8_t thumb, uint32_t size, uint32_t lr) {
	struct rec_last prev = t->rec_last[mode];
	struct rec_last now;
	now.addr = addr;
	now.end = addr + size;
	now.lr = lr;
	now.valid = 1;
	now.thumb = thumb;
	now.lone = (size == (thumb ? 2u : 4u));
	now.called = 0;
	if (prev.valid && !(prev.addr <= addr && addr <= prev.end) && addr != (lr & ~1u)) {
		if (lr == (prev.end | prev.thumb)) {
			now.called = 1;
		} else if (prev.called && prev.lone && lr == prev.lr) {
			int64_t diff = (int64_t)addr - (int64_t)prev.addr;
			if (diff < 0)
				diff = -diff;
			if (thumb != prev.thumb || diff > BRANCH_RANGE) {
				now.called = 1;
			} else {
				uint32_t target = addr | thumb;
				for (int i = 0; i < 13; i++) {
					uint32_t v = 0;
					t->clock->reg_read(uc, t->r_ids[i], &v);
					if (v == target) {
						now.called = 1;
						break;
					}
				}
			}
		}
	}
	t->rec_last[mode] = now;
	return now.called;
}

static void record_call_block(struct trace *t, uint8_t mode, uint8_t prog,
                              uint32_t addr, uint8_t thumb, uint32_t size, uint32_t lr) {
	struct call_last prev = t->call_last[mode];
	struct call_last now = { addr, addr + size, 1, prog, thumb, 0 };
	t->call_last[mode] = now;
	if (!prev.valid)
		return;
	if ((prev.start <= addr && addr <= prev.end) || lr != (prev.end | prev.thumb))
		return;
	uint32_t width = prev.thumb ? 2u : 4u;
	uint32_t site = prev.end - width;
	if (site_lookup_or_check(t, prev.prog, site, width, prev.thumb) == 2)
		calls_inc(t, prev.prog, site, prev.thumb, prog, addr, thumb);
}

void trace_block_hook(void *uc, uint64_t addr64, uint32_t size, void *user) {
	struct trace *t = user;
	struct clock *c = t->clock;
	uint32_t addr = (uint32_t)addr64;
	uint32_t stop = 0;
	uint32_t cpsr = 0, lr = 0;
	int have_cpsr = 0;

	if (t->skip_once) {
		t->skip_once = 0;
		if (addr == t->skip_addr)
			return;
	}

	if (t->record_blocks || t->record_calls) {
		uint8_t prog = running(t, addr);
		c->reg_read(uc, t->cpsr_id, &cpsr);
		c->reg_read(uc, t->lr_id, &lr);
		have_cpsr = 1;
		uint8_t mode = (uint8_t)(cpsr & CPSR_MODE);
		uint8_t thumb = (uint8_t)((cpsr & CPSR_T) ? 1 : 0);
		if (t->record_blocks) {
			uint8_t called = record_block_called(t, uc, mode, addr, thumb, size, lr);
			blocks_add(t, prog, addr, thumb, size, called);
		}
		if (t->record_calls)
			record_call_block(t, mode, prog, addr, thumb, size, lr);
		if (t->oom) {
			c->emu_stop(uc);
			return;
		}
	}

	c->nblocks++;
	if (c->counters)
		update_counters(c);
	if (c->nblocks >= c->deadline)
		stop |= STOP_DEADLINE;
	if (c->irq_pending) {
		if (!have_cpsr)
			c->reg_read(uc, c->cpsr_id, &cpsr);
		if (!(cpsr & CPSR_I))
			stop |= STOP_IRQ;
	}
	if (!(stop & STOP_IRQ)) {
		if (addr64 == c->last_addr) {
			if (++c->spin == c->spin_limit)
				stop |= STOP_SPIN;
		} else {
			c->last_addr = addr64;
			c->spin = 0;
		}
	}
	if (stop) {
		c->reason |= stop;
		t->skip_once = 1;
		t->skip_addr = addr;
		c->emu_stop(uc);
	}
}

void trace_direct_read_hook(void *uc, int access, uint64_t address, int size, int64_t value, void *user) {
	struct trace *t = user;
	uint32_t addr = (uint32_t)address;
	(void)access;
	(void)value;

	if (addr >= FLASH_BASE) {
		addr -= FLASH_BASE;
	} else if (addr < PSRAM_BASE && t->rom_at_zero) {
		return;
	}

	uint32_t pc = 0;
	t->clock->reg_read(uc, t->pc_id, &pc);
	reads_add(t, program_of(t, pc), pc, addr, (uint8_t)size);
	if (t->oom)
		t->clock->emu_stop(uc);
}

static void map_frames_native(struct trace *t, void *uc) {
	if (!t->mem_read || t->paged_first >= t->paged_end) {
		if (t->map_frames)
			t->map_frames();
		return;
	}
	uint32_t lo = t->frames_min_idx, hi = t->frames_max_idx;
	if (hi >= FRAME_COUNT)
		hi = FRAME_COUNT - 1;
	for (uint32_t i = lo; i <= hi; i++) {
		if (t->frames[i] != 0)
			t->frames[i] = 1;
	}
	struct uc_arm_cp_reg cp = { 15, 0, 0, 2, 0, 0, 0, 0 };
	if (t->clock->reg_read(uc, t->cp_reg_id, &cp) != 0)
		return;
	uint32_t table = (uint32_t)cp.val & 0xffffc000u;
	uint32_t mb_start = t->paged_first >> 20;
	uint32_t mb_end = (t->paged_end + 0xfffffu) >> 20;
	uint32_t pages[1024];
	for (uint32_t mb = mb_start; mb < mb_end; mb++) {
		uint32_t entry = 0;
		if (t->mem_read(uc, table + 4u * mb, &entry, 4) != 0)
			continue;
		uint32_t kind = entry & 3u;
		if (kind == 1u) {
			if (t->mem_read(uc, entry & 0xfffffc00u, pages, 0x400) != 0)
				continue;
			for (uint32_t i = 0; i < 256u; i++) {
				uint32_t page = pages[i];
				uint32_t pk = page & 3u;
				if (pk == 2u) {
					uint32_t fbase = page & 0xfffff000u;
					uint32_t vbase = (mb << 20) | (i << 12);
					if (fbase >= PSRAM_BASE && fbase + 0xc00u < PSRAM_BASE + PSRAM_SIZE) {
						uint32_t idx = (fbase - PSRAM_BASE) >> 10;
						for (uint32_t k = 0; k < 4u; k++)
							if (t->frames[idx + k])
								t->frames[idx + k] = vbase | (k << 10);
					}
				} else if (pk == 1u) {
					uint32_t fbase = (page & 0xffff0000u) + ((i << 12) & 0xffffu);
					uint32_t vbase = (mb << 20) | (i << 12);
					if (fbase >= PSRAM_BASE && fbase + 0xc00u < PSRAM_BASE + PSRAM_SIZE) {
						uint32_t idx = (fbase - PSRAM_BASE) >> 10;
						for (uint32_t k = 0; k < 4u; k++)
							if (t->frames[idx + k])
								t->frames[idx + k] = vbase | (k << 10);
					}
				}
			}
		} else if (kind == 3u) {
			if (t->mem_read(uc, entry & 0xfffff000u, pages, 0x1000) != 0)
				continue;
			for (uint32_t i = 0; i < 1024u; i++) {
				uint32_t page = pages[i];
				uint32_t pk = page & 3u;
				uint32_t frame;
				if (pk == 3u)
					frame = page & 0xfffffc00u;
				else if (pk == 2u)
					frame = (page & 0xfffff000u) + ((i & 3u) << 10);
				else
					continue;
				if (frame >= PSRAM_BASE && frame < PSRAM_BASE + PSRAM_SIZE) {
					uint32_t idx = (frame - PSRAM_BASE) >> 10;
					if (t->frames[idx])
						t->frames[idx] = (mb << 20) | (i << 10);
				}
			}
		}
	}
}

void trace_frame_read_hook(void *uc, int access, uint64_t address, int size, int64_t value, void *user) {
	struct trace *t = user;
	uint32_t addr = (uint32_t)address;
	(void)access;
	(void)value;

	if (addr < PSRAM_BASE || addr >= PSRAM_BASE + PSRAM_SIZE)
		return;
	uint32_t idx = (addr - PSRAM_BASE) >> 10;
	uint32_t mapped = t->frames[idx];
	if (mapped == 0)
		return;
	if (mapped == 1) {
		map_frames_native(t, uc);
		mapped = t->frames[idx];
		if (mapped <= 1)
			return;
	}
	addr = mapped | (addr & 0x3ffu);

	uint32_t pc = 0;
	t->clock->reg_read(uc, t->pc_id, &pc);
	reads_add(t, program_of(t, pc), pc, addr, (uint8_t)size);
	if (t->oom)
		t->clock->emu_stop(uc);
}

void trace_read_hook(void *uc, int access, uint64_t address, int size, int64_t value, void *user) {
	struct trace *t = user;
	uint32_t addr = (uint32_t)address;
	(void)access;
	(void)value;

	if (addr >= FLASH_BASE) {
		addr -= FLASH_BASE;
	} else if (addr < PSRAM_BASE && t->rom_at_zero) {
		return;
	}

	int in_direct = 0;
	for (uint32_t i = 0; i < t->n_direct; i++) {
		if (addr >= t->direct_start[i] && addr < t->direct_end[i]) {
			in_direct = 1;
			break;
		}
	}
	if (!in_direct) {
		if (addr < PSRAM_BASE || addr >= PSRAM_BASE + PSRAM_SIZE)
			return;
		uint32_t idx = (addr - PSRAM_BASE) >> 10;
		uint32_t mapped = t->frames[idx];
		if (mapped == 0)
			return;
		if (mapped == 1) {
			map_frames_native(t, uc);
			mapped = t->frames[idx];
			if (mapped <= 1)
				return;
		}
		addr = mapped | (addr & 0x3ffu);
	}

	uint32_t pc = 0;
	t->clock->reg_read(uc, t->pc_id, &pc);
	reads_add(t, program_of(t, pc), pc, addr, (uint8_t)size);
	if (t->oom)
		t->clock->emu_stop(uc);
}

void trace_interrupted(struct trace *t, uint32_t mode, uint32_t mode_changed) {
	if (mode < 32) {
		if (mode_changed)
			t->rec_last[mode].valid = 0;
		t->call_last[mode].valid = 0;
	}
	t->skip_once = 0;
}

void trace_free(struct trace *t) {
	free(t->blocks);
	t->blocks = NULL;
	t->blocks_cap = t->blocks_len = 0;
	free(t->sites);
	t->sites = NULL;
	t->sites_cap = t->sites_len = 0;
	free(t->calls);
	t->calls = NULL;
	t->calls_cap = t->calls_len = 0;
	free(t->reads);
	t->reads = NULL;
	t->reads_cap = t->reads_len = 0;
	free(t->read_l1);
	t->read_l1 = NULL;
	free(t->block_l1);
	t->block_l1 = NULL;
}

size_t trace_struct_size(void) {
	return sizeof(struct trace);
}
