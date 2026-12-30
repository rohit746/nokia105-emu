/* Has the DSP copy its mask ROM, for the ARM in download mode: starts the DSP the way the firmware does
   (0x0400989a), with a program of ours (dsp.teak), asks it for one block after another and leaves them in
   the PSRAM, from where the download loader reads them over USB. docs/DSP-ROM.md has the whole.

   The loader calls run() and goes on when it returns, so every wait here ends. It runs from the PSRAM with
   the caches off. What it writes: the shared memory, the DSP's reset, clock and control words, the
   PSRAM from RESULT on, and the loader's stack. It has no address of the flash or its controller.

   tools/dsprom.py compiles this into one piece without a linker: nothing here may need a relocation, so
   there is one function, no constant tables and no library. JOB and RESULT come from there. */
#include <stdint.h>

typedef volatile uint16_t half;
typedef volatile uint32_t word;

#define REG(address) (*(word *)(address))
#define SHARED ((half *)0x30000000)
#define SHARED_BYTES 0x2000
#define RESET_SET REG(0x8b001068)
#define RESET_CLEAR REG(0x8b002068)
#define RESET_DSP (1u << 16)
#define CONTROL REG(0x8b0001a0)         /* bit 16: start the ROM; 18 to 21: the DSP's memories to the ARM */
#define FROM_ROM (1u << 16)
#define ARM_SHARED (1u << 18)
#define ARM_OTHERS (7u << 19)
#define CLOCK REG(0x8b0001c0)           /* bits 3 to 7 */
#define INT_STATE REG(0x8b000140)
#define INT_CLEAR REG(0x8b000160)
#define FROM_DSP (1u << 2)

/* how often a word is looked at before a wait is given up: once, and in all. The computer waits 15 s */
#define PATIENCE 400000u
#define PATIENCE_ALL 4000000u
#define TRIES 8

#define PIECE 0x400                     /* words that the DSP's ROM takes at a time */
#define BLOCK 0x200                     /* and that dsp.teak gives */
enum { NUMBER, KIND, BANK, FROM, COUNT, PAGE, ANSWER = 7, SUM, SUMS, STARTS, WORDS = 0x100 };

struct range { uint16_t kind, bank, page, from; uint32_t count; };
struct job {
	uint32_t magic, start, words, ranges;
	struct range range[16];
	uint16_t program[];
};
struct result {
	word magic, stage, error, detail, patience, retries, starts, copied;
	word before[4], after[4], reserved[16];
	half data[];
};

#define MARK 0x4d4f5250u                /* "PROM" */
#define DONE 0x454e4f44u                /* "DONE" */

#define INLINE static inline __attribute__((always_inline))

INLINE void pause_(void) {
	for (uint32_t i = 0; i < 400; i++)
		__asm__ volatile("");
}

/* the two sides have clocks of their own: written until it reads back right, as 0x04009644 does */
INLINE int put(struct result *out, int at, uint32_t value) {
	for (int i = 0; i < 1000; i++) {
		SHARED[at] = value;
		if (SHARED[at] == (value & 0xffff))
			return 1;
	}
	out->detail = at;
	return 0;
}

/* waits until the bits of a halfword of the shared memory are what they should be */
INLINE int wait(struct result *out, int at, uint32_t bits, uint32_t value) {
	uint32_t left = out->patience, end = left > PATIENCE ? left - PATIENCE : 0;
	while (left > end) {
		left--;
		if ((SHARED[at] & bits) == value && (SHARED[at] & bits) == value) {
			out->patience = left;
			return 1;
		}
	}
	out->patience = left;
	out->detail = at;
	return 0;
}

#define FAIL(number) do { out->error = (number); goto end; } while (0)

void run(void) {
	const struct job *job = (const struct job *)JOB;
	struct result *out = (struct result *)RESULT;
	uint32_t i, r, at, n, number = 0, done = 0;

	out->magic = MARK;
	out->stage = 0;
	out->error = out->detail = out->retries = out->starts = out->copied = 0;
	out->patience = PATIENCE_ALL;
	out->before[0] = CONTROL;
	out->before[1] = CLOCK;
	out->before[2] = REG(0x8b000068);
	out->before[3] = INT_STATE;
	if (job->magic != MARK || out->magic != MARK)
		FAIL(1);

	/* the DSP is held in reset, and then its ROM runs */
	out->stage = 1;
	RESET_SET = RESET_DSP;
	pause_();
	CONTROL = (CONTROL & ~ARM_OTHERS) | ARM_SHARED;
	for (i = 0; i < SHARED_BYTES / 2; i++)
		SHARED[i] = 0;
	CLOCK = CLOCK & ~0xf8u;
	CLOCK = CLOCK | 4 << 3;
	CONTROL = (CONTROL & 0xffff0000u) | job->start;
	CONTROL = CONTROL | FROM_ROM;
	pause_();
	if (!put(out, 0, 1))
		FAIL(2);
	RESET_CLEAR = RESET_DSP;
	INT_CLEAR = FROM_DSP;

	/* the program, in pieces, as 0x0400975e and 0x04009644 send it */
	out->stage = 2;
	if (!wait(out, 1, 1, 1))
		FAIL(3);
	out->stage = 3;
	for (at = 0; at < job->words; at += n) {
		n = job->words - at < PIECE ? job->words - at : PIECE;
		if (!put(out, 2, at) || !put(out, 3, n))
			FAIL(4);
		for (i = 0; i < n; i++)
			SHARED[4 + i] = job->program[at + i];
		if (!put(out, 0, 3))
			FAIL(4);
		if (!wait(out, 1, 2, 2))
			FAIL(5);
		if (!put(out, 0, 1) || !put(out, 0, 1 | 4))
			FAIL(4);
		if (!wait(out, 1, 4, 4))
			FAIL(6);
		for (i = 0; !(INT_STATE & FROM_DSP); i++)
			if (i > PATIENCE)
				FAIL(7);
		INT_CLEAR = FROM_DSP;
		INT_CLEAR = FROM_DSP << 1;
		if (!put(out, 0, 1))
			FAIL(4);
		out->copied = at + n;
	}
	if (!put(out, 0, 8))
		FAIL(4);

	/* held again, and then the program runs */
	out->stage = 4;
	CLOCK = CLOCK & ~0xf8u;
	CONTROL = CONTROL & ~FROM_ROM;
	RESET_SET = RESET_DSP;
	pause_();
	for (i = 0; i < 0x800; i++)
		if (!put(out, i, 0))
			FAIL(8);
	RESET_CLEAR = RESET_DSP;
	out->copied = 0;
	if (!wait(out, STARTS, 0xffff, 1))
		FAIL(9);

	out->stage = 5;
	for (r = 0; r < job->ranges; r++) {
		const struct range *range = &job->range[r];
		for (at = 0; at < range->count; at += n) {
			uint32_t tries, sum, sums;
			n = range->count - at < BLOCK ? range->count - at : BLOCK;
			for (tries = 0;; tries++) {
				if (tries == TRIES)
					FAIL(12);
				number = number % 0x7fff + 1;
				if (!put(out, KIND, range->kind) || !put(out, BANK, range->bank) || !put(out, PAGE, range->page)
						|| !put(out, FROM, range->from + at) || !put(out, COUNT, n) || !put(out, NUMBER, number))
					FAIL(10);
				if (!wait(out, ANSWER, 0xffff, number))
					FAIL(11);
				for (i = sum = sums = 0; i < n; i++) {
					uint32_t value = SHARED[WORDS + i];
					out->data[done + i] = value;
					value = out->data[done + i];
					sum = (sum + value) & 0xffff;
					sums = (sums + sum) & 0xffff;
				}
				if (sum == SHARED[SUM] && sums == SHARED[SUMS])
					break;
				out->retries++;
			}
			done += n;
			out->copied = done;
		}
	}
	out->stage = 6;
	if (SHARED[STARTS] != 1)                /* something reset the DSP meanwhile */
		out->error = 13;

end:
	out->starts = SHARED[STARTS];
	RESET_SET = RESET_DSP;                  /* and there the DSP stays */
	pause_();
	CONTROL = out->before[0];
	CLOCK = out->before[1];
	out->after[0] = CONTROL;
	out->after[1] = CLOCK;
	out->after[2] = REG(0x8b000068);
	out->after[3] = INT_STATE;
	if (!out->error)
		out->magic = DONE;
}
