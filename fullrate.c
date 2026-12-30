/* The full rate speech codec of GSM (RPE-LTP), written from 3GPP TS 06.10: 20 ms
 * of speech, 160 samples at 8 kHz, become 260 bits and samples again. speech.py
 * uses it for both ends of a call, as the phone's own is in its DSP, whose
 * program isn't run.
 *
 * All of it is the arithmetic with 16 and 32 bits that clause 5 spells out, so
 * that each result is the same to the bit. The numbers behind a function are
 * the clauses it follows.
 *
 * A frame is kept in 33 bytes: four bits that are 0xd and the 76 numbers of
 * table 1.1, each with its highest bit first (RFC 3551, 4.5.8.1).
 *
 * build: make
 */
#include <stdint.h>
#include <string.h>

enum { SAMPLES = 160, PIECE = 40, PIECES = 4, ORDER = 8, PULSES = 13, LONGEST = 120, NUMBERS = 76, BYTES = 33 };
enum { MAGIC = 0xd, MUTED = 16 };
/* places in a frame's numbers: 8 log area ratios, then for each piece the lag, its gain, the grid, the
 * loudest pulse and the 13 pulses */
enum { LAG, GAIN, GRID, LOUDEST, PULSE, OF_PIECE = PULSE + PULSES };

typedef int16_t word;
typedef int32_t longword;

struct coder {
	word before, z1, emphasis;   /* 5.2.1 to 5.2.3 */
	longword z2;
	word ratios[ORDER];          /* those of the frame before */
	word filter[ORDER];
	word past[LONGEST + PIECE];  /* the residual that the decoder has */
};

struct decoder {
	word ratios[ORDER], filter[ORDER + 1], emphasis, lag;
	word past[LONGEST + PIECE];
	word last[NUMBERS];          /* the last frame, for one that is missing */
	word lost;                   /* how many are missing now */
};

static const word RATIO_A[] = {20480, 20480, 20480, 20480, 13964, 15360, 8534, 9036};       /* table 5.1 */
static const word RATIO_B[] = {0, 0, 2048, -2560, 94, -1792, -341, -1144};
static const word RATIO_LEAST[] = {-32, -32, -16, -16, -8, -8, -4, -4};
static const word RATIO_MOST[] = {31, 31, 15, 15, 7, 7, 3, 3};
static const word RATIO_INVERSE[] = {13107, 13107, 13107, 13107, 19223, 17476, 31454, 29708};       /* 5.2 */
static const word GAIN_LIMIT[] = {6554, 16384, 26214, 32767};    /* 5.3a */
static const word GAIN_VALUE[] = {3277, 11469, 21299, 32767};    /* 5.3b */
static const word WEIGHT[] = {-134, -374, 0, 2054, 5741, 8192, 5741, 2054, 0, -374, -134};      /* 5.4 */
static const word NORMAL_INVERSE[] = {29128, 26215, 23832, 21846, 20165, 18725, 17476, 16384};      /* 5.5 */
static const word NORMAL[] = {18431, 20479, 22527, 24575, 26623, 28671, 30719, 32767};      /* 5.6 */

/* the operations of 5.1 */

static word cut(longword v) {
	return (word)(v > 32767 ? 32767 : v < -32768 ? -32768 : v);
}

static word add(word a, word b) {
	return cut((longword)a + b);
}

static word sub(word a, word b) {
	return cut((longword)a - b);
}

static longword add_long(longword a, longword b) {
	int64_t v = (int64_t)a + b;
	return (longword)(v > INT32_MAX ? INT32_MAX : v < INT32_MIN ? INT32_MIN : v);
}

static word mult(word a, word b) {
	return a == -32768 && b == -32768 ? 32767 : (word)((longword)a * b >> 15);
}

static word mult_r(word a, word b) {
	return a == -32768 && b == -32768 ? 32767 : (word)(((longword)a * b + 16384) >> 15);
}

static word absolute(word a) {
	return a == -32768 ? 32767 : (word)(a < 0 ? -a : a);
}

static word signed_as(word size, word sign) {
	return (word)(sign < 0 ? -size : size);
}

/* how far a number can go to the left until its highest bit counts */
static int norm(longword a) {
	uint32_t v = (uint32_t)(a < 0 ? ~a : a);
	int n = 0;
	if (!v)
		return a ? 31 : 0;
	while (!(v & 0x40000000)) {
		v <<= 1;
		n++;
	}
	return n;
}

/* a / b in 15 bits, for 0 <= a <= b */
static word divide(word a, word b) {
	longword rest = a;
	word result = 0;
	for (int i = 0; i < 15; i++) {
		result = (word)(result << 1);
		rest <<= 1;
		if (rest >= b) {
			rest -= b;
			result++;
		}
	}
	return result;
}

static longword shifted(longword v, int left) {
	return left >= 0 ? (longword)((uint32_t)v << left) : v >> -left;
}

/* the short-term part, for both ends */

/* 5.2.8 */
static void ratios_read(const word *codes, word *ratios) {
	for (int i = 0; i < ORDER; i++) {
		word v = (word)((codes[i] + RATIO_LEAST[i]) * 1024);
		v = sub(v, (word)(RATIO_B[i] * 2));
		v = mult_r(RATIO_INVERSE[i], v);
		ratios[i] = add(v, v);
	}
}

/* 5.2.9: the reflection coefficients for a part of the frame, between those of the frame before and its own */
static void reflections(const word *before, const word *now, int part, word *out) {
	for (int i = 0; i < ORDER; i++) {
		word b = before[i], n = now[i], v, size;
		if (part == 0)
			v = add(add((word)(b >> 2), (word)(n >> 2)), (word)(b >> 1));
		else if (part == 1)
			v = add((word)(b >> 1), (word)(n >> 1));
		else if (part == 2)
			v = add(add((word)(b >> 2), (word)(n >> 2)), (word)(n >> 1));
		else
			v = n;
		size = absolute(v);
		if (size < 11059)
			size = (word)(size << 1);
		else if (size < 20070)
			size = add(size, 11059);
		else
			size = add((word)(size >> 2), 26112);
		out[i] = signed_as(size, v);
	}
}

static const int PART_ENDS[] = {13, 27, 40, SAMPLES};

/* the pulses, for both ends */

/* 5.2.15: the loudest pulse as exponent and mantissa */
static void loudness_split(word code, int *exponent, int *mantissa) {
	int e = code > 15 ? (code >> 3) - 1 : 0, m = code - e * 8;
	if (!m) {
		e = -4;
		m = 7;
	} else {
		while (m <= 7) {
			m = m << 1 | 1;
			e--;
		}
		m -= 8;
	}
	*exponent = e;
	*mantissa = m;
}

/* 5.2.16 and 5.2.17: a piece's pulses on their grid */
static void pulses_read(const word *piece, word *out) {
	int exponent, mantissa, right;
	loudness_split(piece[LOUDEST], &exponent, &mantissa);
	right = 6 - exponent;
	memset(out, 0, PIECE * sizeof *out);
	for (int i = 0; i < PULSES; i++) {
		word v = (word)((piece[PULSE + i] * 2 - 7) * 4096);
		v = mult_r(NORMAL[mantissa], v);
		v = add(v, (word)(right ? 1 << (right - 1) : 0));
		out[piece[GRID] + 3 * i] = (word)(v >> right);
	}
}

/* the coder */

/* 5.2.4 to 5.2.7: the log area ratios of a frame, as codes */
static void ratios_find(word *s, word *codes) {
	longword sums[ORDER + 1];
	word p[ORDER + 1], k[ORDER + 1], r[ORDER] = {0}, loudest = 0;
	int down, up;

	for (int i = 0; i < SAMPLES; i++)
		if (absolute(s[i]) > loudest)
			loudest = absolute(s[i]);
	down = loudest ? 4 - norm((longword)loudest << 16) : 0;
	if (down > 0)
		for (int i = 0; i < SAMPLES; i++)
			s[i] = mult_r(s[i], (word)(16384 >> (down - 1)));
	for (int lag = 0; lag <= ORDER; lag++) {
		longword sum = 0;
		for (int i = lag; i < SAMPLES; i++)
			sum += (longword)s[i] * s[i - lag];
		sums[lag] = sum * 2;
	}
	if (down > 0)
		for (int i = 0; i < SAMPLES; i++)
			s[i] = (word)(s[i] * (1 << down));

	if (sums[0]) {
		up = norm(sums[0]);
		for (int i = 0; i <= ORDER; i++)
			p[i] = k[i] = (word)(shifted(sums[i], up) >> 16);
		for (int n = 0; n < ORDER; n++) {
			word size = absolute(p[1]);
			if (p[0] < size)
				break;
			r[n] = divide(size, p[0]);
			if (p[1] > 0)
				r[n] = (word)-r[n];
			if (n == ORDER - 1)
				break;
			p[0] = add(p[0], mult_r(p[1], r[n]));
			for (int m = 1; m < ORDER - n; m++) {
				word next = p[m + 1];
				p[m] = add(next, mult_r(k[m], r[n]));
				k[m] = add(k[m], mult_r(next, r[n]));
			}
		}
	}
	for (int i = 0; i < ORDER; i++) {
		word size = absolute(r[i]), v;
		if (size < 22118)
			size = (word)(size >> 1);
		else if (size < 31130)
			size = (word)(size - 11059);
		else
			size = (word)((size - 26112) * 4);
		v = mult(RATIO_A[i], signed_as(size, r[i]));
		v = add(add(v, RATIO_B[i]), 256);
		v = (word)(v >> 9);
		v = v > RATIO_MOST[i] ? RATIO_MOST[i] : v < RATIO_LEAST[i] ? RATIO_LEAST[i] : v;
		codes[i] = (word)(v - RATIO_LEAST[i]);
	}
}

/* 5.2.11: how far back the past resembles a piece most, and with which gain */
static void lag_find(const word *d, const word *past, word *lag, word *gain) {
	const word *now = past + LONGEST;
	word loudest = 0, scaled[PIECE], r, s;
	longword best = 0, power = 0;
	int down, up;

	for (int i = 0; i < PIECE; i++)
		if (absolute(d[i]) > loudest)
			loudest = absolute(d[i]);
	up = loudest ? norm((longword)loudest << 16) : 0;
	down = loudest && up <= 6 ? 6 - up : 0;
	for (int i = 0; i < PIECE; i++)
		scaled[i] = (word)(d[i] >> down);
	*lag = PIECE;
	*gain = 0;
	for (int far = PIECE; far <= LONGEST; far++) {
		longword sum = 0;
		for (int i = 0; i < PIECE; i++)
			sum += (longword)scaled[i] * now[i - far];
		if (sum > best) {
			best = sum;
			*lag = (word)far;
		}
	}
	best = best * 2 >> (6 - down);
	for (int i = 0; i < PIECE; i++) {
		longword v = now[i - *lag] >> 3;
		power += v * v;
	}
	power *= 2;
	if (best <= 0)
		return;
	if (best >= power) {
		*gain = 3;
		return;
	}
	up = norm(power);
	r = (word)(shifted(best, up) >> 16);
	s = (word)(shifted(power, up) >> 16);
	while (*gain < 3 && r > mult(s, GAIN_LIMIT[*gain]))
		++*gain;
}

/* 5.2.13 to 5.2.15: what is left of a piece as 13 pulses */
static void pulses_find(const word *e, word *piece) {
	word padded[PIECE + 10] = {0}, x[PIECE], loudest = 0;
	longword most = 0;
	int exponent = 0, mantissa;

	memcpy(padded + 5, e, PIECE * sizeof *e);
	for (int i = 0; i < PIECE; i++) {
		longword sum = 4096;
		for (int j = 0; j < 11; j++)
			sum += (longword)padded[i + j] * WEIGHT[j];
		x[i] = cut(sum >> 13);
	}
	piece[GRID] = 0;
	for (int m = 0; m < 4; m++) {
		longword sum = 0;
		for (int i = 0; i < PULSES; i++) {
			longword v = x[m + 3 * i] >> 2;
			sum += v * v;
		}
		if (sum > most) {
			most = sum;
			piece[GRID] = (word)m;
		}
	}
	for (int i = 0; i < PULSES; i++)
		if (absolute(x[piece[GRID] + 3 * i]) > loudest)
			loudest = absolute(x[piece[GRID] + 3 * i]);
	for (int v = loudest >> 9; v > 0 && exponent < 6; v >>= 1)
		exponent++;
	piece[LOUDEST] = add((word)(loudest >> (exponent + 5)), (word)(exponent << 3));
	loudness_split(piece[LOUDEST], &exponent, &mantissa);
	for (int i = 0; i < PULSES; i++) {
		word v = (word)(x[piece[GRID] + 3 * i] * (1 << (6 - exponent)));
		piece[PULSE + i] = (word)((mult(v, NORMAL_INVERSE[mantissa]) >> 12) + 4);
	}
}

static void encode(struct coder *c, const word *in, word *numbers) {
	word s[SAMPLES], ratios[ORDER], r[ORDER];

	/* 5.2.0 to 5.2.3: 13 bits count; no constant part, and the high frequencies raised */
	for (int i = 0; i < SAMPLES; i++) {
		word v = (word)((in[i] >> 3) * 4), high, low;
		longword s2 = (longword)sub(v, c->z1) * 32768;
		c->z1 = v;
		high = (word)(c->z2 >> 15);
		low = (word)(c->z2 - high * 32768);
		s2 = add_long(s2, mult_r(low, 32735));
		c->z2 = add_long((longword)high * 32735, s2);
		v = (word)(add_long(c->z2, 16384) >> 15);
		s[i] = add(v, mult_r(c->emphasis, -28180));
		c->emphasis = v;
	}
	ratios_find(s, numbers);
	ratios_read(numbers, ratios);
	for (int part = 0, i = 0; part < 4; part++) {       /* 5.2.10 */
		reflections(c->ratios, ratios, part, r);
		for (; i < PART_ENDS[part]; i++) {
			word d = s[i], keep = s[i];
			for (int n = 0; n < ORDER; n++) {
				word u = c->filter[n];
				c->filter[n] = keep;
				keep = add(u, mult_r(r[n], d));
				d = add(d, mult_r(r[n], u));
			}
			s[i] = d;
		}
	}
	memcpy(c->ratios, ratios, sizeof ratios);
	for (int n = 0; n < PIECES; n++) {
		word *piece = numbers + ORDER + n * OF_PIECE, *now = c->past + LONGEST, guess[PIECE], rest[PIECE];
		const word *d = s + n * PIECE;
		lag_find(d, c->past, &piece[LAG], &piece[GAIN]);
		for (int i = 0; i < PIECE; i++) {               /* 5.2.12 */
			guess[i] = mult_r(GAIN_VALUE[piece[GAIN]], now[i - piece[LAG]]);
			rest[i] = sub(d[i], guess[i]);
		}
		pulses_find(rest, piece);
		pulses_read(piece, rest);
		for (int i = 0; i < PIECE; i++)                 /* 5.2.18 */
			now[i] = add(rest[i], guess[i]);
		memmove(c->past, c->past + PIECE, LONGEST * sizeof *c->past);
	}
}

/* the decoder: 5.3 */

static void decode(struct decoder *c, const word *numbers, word *out) {
	word s[SAMPLES], ratios[ORDER], r[ORDER];

	for (int n = 0; n < PIECES; n++) {
		const word *piece = numbers + ORDER + n * OF_PIECE;
		word *now = c->past + LONGEST, rest[PIECE];
		pulses_read(piece, rest);
		if (piece[LAG] >= PIECE && piece[LAG] <= LONGEST)
			c->lag = piece[LAG];
		for (int i = 0; i < PIECE; i++)
			now[i] = s[n * PIECE + i] = add(rest[i], mult_r(GAIN_VALUE[piece[GAIN]], now[i - c->lag]));
		memmove(c->past, c->past + PIECE, LONGEST * sizeof *c->past);
	}
	ratios_read(numbers, ratios);
	for (int part = 0, i = 0; part < 4; part++) {
		reflections(c->ratios, ratios, part, r);
		for (; i < PART_ENDS[part]; i++) {
			word v = s[i];
			for (int n = ORDER - 1; n >= 0; n--) {
				v = sub(v, mult_r(r[n], c->filter[n]));
				c->filter[n + 1] = add(c->filter[n], mult_r(r[n], v));
			}
			c->filter[0] = v;
			c->emphasis = add(v, mult_r(c->emphasis, 28180));
			out[i] = (word)(add(c->emphasis, c->emphasis) & ~7);
		}
	}
	memcpy(c->ratios, ratios, sizeof ratios);
}

/* the bits of a frame */

static int bits_of(int number) {
	static const int RATIO[] = {6, 6, 5, 5, 4, 4, 3, 3}, HEAD[] = {7, 2, 2, 6};
	int place = (number - ORDER) % OF_PIECE;
	return number < ORDER ? RATIO[number] : place < PULSE ? HEAD[place] : 3;
}

static void pack(const word *numbers, uint8_t *out) {
	int at = 4;
	memset(out, 0, BYTES);
	out[0] = MAGIC << 4;
	for (int n = 0; n < NUMBERS; n++)
		for (int bit = bits_of(n) - 1; bit >= 0; bit--, at++)
			out[at / 8] |= (uint8_t)((numbers[n] >> bit & 1) << (7 - at % 8));
}

static void unpack(const uint8_t *in, word *numbers) {
	int at = 4;
	for (int n = 0; n < NUMBERS; n++) {
		numbers[n] = 0;
		for (int bit = bits_of(n); bit > 0; bit--, at++)
			numbers[n] = (word)(numbers[n] << 1 | (in[at / 8] >> (7 - at % 8) & 1));
	}
}

/* for speech.py */

int fullrate_coder_size(void) {
	return sizeof(struct coder);
}

int fullrate_decoder_size(void) {
	return sizeof(struct decoder);
}

void fullrate_encode(struct coder *c, const word *in, uint8_t *out) {
	word numbers[NUMBERS];
	encode(c, in, numbers);
	pack(numbers, out);
}

/* The samples of a frame. Without one (in is null) the last one is said again, more quietly each time, and
 * after MUTED of them there is silence, as 06.11, clause 6, wants it. */
void fullrate_decode(struct decoder *c, const uint8_t *in, word *out) {
	if (!c->lag) {                                          /* it begins: table 4.3 */
		c->lag = PIECE;
		c->lost = MUTED;
	}
	if (in)
		unpack(in, c->last);
	c->lost = (word)(in ? 0 : c->lost < MUTED ? c->lost + 1 : MUTED);
	if (c->lost < MUTED)
		decode(c, c->last, out);
	else
		memset(out, 0, SAMPLES * sizeof *out);
	if (c->lost > 1)
		for (int i = 0; i < SAMPLES; i++)
			out[i] = (word)((longword)out[i] * (MUTED + 1 - c->lost) / MUTED);
}
