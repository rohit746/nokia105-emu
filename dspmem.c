/* The memory shared with the DSP (dsp.py), in C.
 *
 * Layer 1 writes a frame every 4.6 ms and looks where the DSP is many times
 * in between, all of it plain storage. This keeps the words, and only calls
 * Python for the two that the DSP waits for: what the ARM asks its ROM for,
 * and the end of the ring of frames. It also counts accesses per address for
 * the report, as Machine._mmio_read/_mmio_write do for the other peripherals.
 *
 * build: make
 */
#include <stdint.h>

#define SIZE 0x2000u

/* places, as in dsp.py */
enum {
	REQUEST = 0x000,       /* with the ROM's answer in the upper half */
	ANSWER = 0x002,
	FRAMES_END = 0x23c,
};

typedef int (*reg_read_fn)(void *uc, int regid, void *value);
typedef void (*written_fn)(uint32_t offset, uint32_t word);
typedef void (*looked_fn)(uint32_t offset, uint32_t value);

struct dsp_mem {
	uint32_t words[SIZE / 4];
	uint32_t reads[SIZE], writes[SIZE];      /* per byte address */
	uint32_t first_pc[SIZE];
	uint32_t last_read[SIZE], last_write[SIZE];
	uint64_t *epoch;             /* counts register writes, for the loops that poll */
	reg_read_fn reg_read;
	written_fn written;          /* after a write to one of those two words */
	looked_fn looked;            /* a look at the ROM's answer, which the ARM waits for in a loop */
	int32_t pc_id;
	uint32_t watch_from, watch_to;           /* the bus monitor's places (busmon.py), without the last */
	written_fn watched;          /* after a write to one of them */
};

static void note_first(struct dsp_mem *p, void *uc, uint32_t off) {
	if (!p->reads[off] && !p->writes[off])
		p->reg_read(uc, p->pc_id, &p->first_pc[off]);
}

static uint32_t size_mask(unsigned size) {
	return size >= 4 ? 0xffffffffu : (1u << 8 * size) - 1;
}

uint64_t dsp_mem_read(void *uc, uint64_t offset, unsigned size, void *user) {
	struct dsp_mem *p = user;
	uint32_t off = (uint32_t)offset & (SIZE - 1);
	uint32_t value = p->words[off / 4] >> 8 * (off & 3) & size_mask(size);
	note_first(p, uc, off);
	p->reads[off]++;
	p->last_read[off] = value;
	if (off == ANSWER)
		p->looked(off, value);
	return value;
}

void dsp_mem_write(void *uc, uint64_t offset, unsigned size, uint64_t value, void *user) {
	struct dsp_mem *p = user;
	uint32_t off = (uint32_t)offset & (SIZE - 1), word = off & ~3u;
	uint32_t shift = 8 * (off & 3), mask = size_mask(size) << shift;
	uint32_t *at = &p->words[off / 4];

	note_first(p, uc, off);
	p->writes[off]++;
	++*p->epoch;
	p->last_write[off] = (uint32_t)value & size_mask(size);
	*at = (*at & ~mask) | ((uint32_t)value << shift & mask);
	if (word == REQUEST || word == FRAMES_END)
		p->written(word, *at);
	if (off >= p->watch_from && off < p->watch_to)
		p->watched(off, (uint32_t)value & size_mask(size));
}
