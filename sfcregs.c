/* Register page of the serial flash controller (sfc.py), in C.
 *
 * Demand paging keeps the flash controller busy: over half of all register
 * accesses go here, most of them plain storage while a command is staged.
 * This handles the accesses natively and only calls Python to run a
 * command (soft_req bit 0). It also counts accesses per address for the
 * report, as Machine._mmio_read/_mmio_write do for the other peripherals.
 *
 * build: make
 */
#include <stdint.h>

#define PAGE 0x1000u

/* register offsets, as in sfc.py */
enum {
	SOFT_REQ = 0x04,
	TBUF_CLR = 0x08,
	INT_CLR = 0x0c,
	STATUS = 0x10,
	CMD = 0x40,
	TYPE_INFO = 0x70,
};

typedef int (*reg_read_fn)(void *uc, int regid, void *value);
typedef void (*execute_fn)(void);
typedef void (*polled_fn)(uint32_t offset, uint32_t value);

struct sfc_page {
	uint32_t regs[PAGE / 4];
	uint32_t reads[PAGE], writes[PAGE];      /* per byte address */
	uint32_t first_pc[PAGE];
	uint32_t last_read[PAGE], last_write[PAGE];
	uint64_t poll_epoch[PAGE];   /* epoch of the latest read */
	uint32_t poll_count[PAGE];   /* reads alike since something was written */
	uint64_t epoch;              /* register writes, here and in Python */
	reg_read_fn reg_read;
	execute_fn execute;                      /* run the staged command */
	polled_fn polled;                        /* a read reached poll_limit */
	int32_t pc_id;
	uint32_t poll_limit;
};

static void note_first(struct sfc_page *p, void *uc, uint32_t off) {
	if (!p->reads[off] && !p->writes[off])
		p->reg_read(uc, p->pc_id, &p->first_pc[off]);
}

static uint32_t size_mask(unsigned size) {
	return size >= 4 ? 0xffffffffu : (1u << 8 * size) - 1;
}

uint64_t sfc_read(void *uc, uint64_t offset, unsigned size, void *user) {
	struct sfc_page *p = user;
	uint32_t off = (uint32_t)offset & (PAGE - 1);
	uint32_t value = p->regs[off / 4] >> 8 * (off & 3) & size_mask(size);
	note_first(p, uc, off);
	p->reads[off]++;
	if (p->poll_epoch[off] != p->epoch || p->last_read[off] != value)
		p->poll_count[off] = 0;
	p->poll_epoch[off] = p->epoch;
	p->last_read[off] = value;
	if (++p->poll_count[off] == p->poll_limit)
		p->polled(off, value);
	return value;
}

void sfc_write(void *uc, uint64_t offset, unsigned size, uint64_t value, void *user) {
	struct sfc_page *p = user;
	uint32_t off = (uint32_t)offset & (PAGE - 1);
	uint32_t shift = 8 * (off & 3), mask = size_mask(size) << shift;
	uint32_t *reg = &p->regs[off / 4];
	uint32_t i;

	note_first(p, uc, off);
	p->writes[off]++;
	p->epoch++;
	p->last_write[off] = (uint32_t)value & size_mask(size);
	*reg = (*reg & ~mask) | ((uint32_t)value << shift & mask);
	switch (off & ~3u) {
	case SOFT_REQ:
		if (*reg & 1) {
			p->execute();
			*reg &= ~1u;
			p->regs[STATUS / 4] |= 1;
		}
		break;
	case TBUF_CLR:
		if (*reg & 1) {
			for (i = 0; i < 12; i++)
				p->regs[CMD / 4 + i] = 0;
			for (i = 0; i < 3; i++)
				p->regs[TYPE_INFO / 4 + i] = 0;
		}
		break;
	case INT_CLR:
		p->regs[STATUS / 4] &= ~1u;
		break;
	}
}
