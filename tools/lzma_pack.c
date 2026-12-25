/* Shared-library wrapper around the LZMA SDK's encoder (third_party/lzma), which
 * makes the streams of Spreadtrum's variant that lzma_sprd.c decodes.
 *
 * build: make
 */
#include <stdlib.h>
#include "LzmaEnc.h"

static void *get(void *p, size_t size) { (void)p; return malloc(size); }
static void put(void *p, void *address) { (void)p; free(address); }
static ISzAlloc memory = { get, put };

/* Encodes src into dst, without the header of 13 bytes and without an end
 * mark. fast: the quick way of choosing matches (hash chains, no look ahead) instead
 * of the thorough one (binary trees). Returns 0 and sets dst_size to the bytes made. */
int lzma_pack(const unsigned char *src, size_t src_size, unsigned char *dst, size_t *dst_size,
		unsigned dictionary, int lc, int lp, int pb, int fast) {
	CLzmaEncProps props;
	Byte header[LZMA_PROPS_SIZE];
	SizeT header_size = sizeof header, size = *dst_size;
	int result;
	LzmaEncProps_Init(&props);
	props.dictSize = dictionary;
	props.lc = lc;
	props.lp = lp;
	props.pb = pb;
	props.fb = 32;
	props.algo = !fast;
	props.btMode = !fast;
	props.numHashBytes = 4;
	props.numThreads = 1;
	result = LzmaEncode(dst, &size, src, src_size, &props, header, &header_size, 0, NULL, &memory, &memory);
	*dst_size = size;
	return result;
}
