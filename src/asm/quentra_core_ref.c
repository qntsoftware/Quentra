#include "quentra_abi.h"

static uint64_t rotr64(uint64_t x, unsigned int n) {
    return (x >> n) | (x << (64u - n));
}

static uint64_t gf2_add(uint64_t a, uint64_t b) {
    return (a | b) - (a & b);
}

static uint64_t gf2_xtime(uint64_t a) {
    uint64_t mask = 0ULL - (a >> 63);
    uint64_t shifted = a << 1;
    uint64_t red = mask & 0x1BULL;
    return gf2_add(shifted, red);
}

static uint64_t gf2_poly_mix(uint64_t a) {
    uint64_t t1 = gf2_xtime(a);
    uint64_t t2 = gf2_xtime(t1);
    uint64_t t3 = gf2_xtime(t2);
    uint64_t t4 = gf2_xtime(t3);
    return gf2_add(gf2_add(a, t1), t4);
}

static void arx_g(uint64_t *a, uint64_t *b, uint64_t *c, uint64_t *d) {
    *a += *b;
    *d = gf2_add(*d, *a);
    *d = rotr64(*d, 32u);
    *c += *d;
    *b = gf2_add(*b, *c);
    *b = rotr64(*b, 24u);
    *a += *b;
    *d = gf2_add(*d, *a);
    *d = rotr64(*d, 16u);
    *c += *d;
    *b = gf2_add(*b, *c);
    *b = rotr64(*b, 63u);
}

static void qcrf_step(
    uint64_t *dst,
    uint64_t src,
    uint64_t c1,
    uint64_t c2,
    uint64_t phase_mask,
    uint64_t rc,
    unsigned int shift
) {
    uint64_t odd_mul = (*dst) * ((src << 1) | 1ULL);
    uint64_t folded = gf2_add(odd_mul, rotr64(odd_mul, 32u));
    uint64_t field_val = gf2_poly_mix(gf2_add(*dst, folded));
    uint64_t cubic = (src & c1 & c2) + ((~src) & c1);
    uint64_t mixed = gf2_add(field_val, rotr64(cubic, 19u));
    uint64_t phase_fold = gf2_add(src & phase_mask, rotr64(mixed & (~phase_mask), shift));
    *dst = gf2_add(mixed, phase_fold) + rc;
}

uint32_t quentra_asm_capabilities(void) {
#if defined(__wasm_simd128__)
    return (uint32_t)QUENTRA_CAP_WASM_SIMD;
#elif defined(__ARM_NEON)
    return (uint32_t)QUENTRA_CAP_ARM_NEON;
#else
    return (uint32_t)QUENTRA_CAP_NONE;
#endif
}

void quentra_asm_diffuse_mix(
    uint64_t dst[QUENTRA_BLOCK_WORDS],
    const uint64_t src[QUENTRA_BLOCK_WORDS]
) {
    const uint64_t c = 0x9E3779B97F4A7C15ULL;
    uint64_t s0;
    uint64_t s1;
    uint64_t s2;
    uint64_t s3;
    uint64_t s4;
    uint64_t s5;
    uint64_t s6;
    uint64_t s7;

    if (dst == NULL || src == NULL) {
        return;
    }

    s0 = gf2_add((dst[0] + c) * ((src[0] << 1) | 1ULL), rotr64(src[3], 13u));
    s1 = gf2_add((dst[1] + c) * ((src[1] << 1) | 1ULL), rotr64(src[4], 19u));
    s2 = gf2_add((dst[2] + c) * ((src[2] << 1) | 1ULL), rotr64(src[5], 29u));
    s3 = gf2_add((dst[3] + c) * ((src[3] << 1) | 1ULL), rotr64(src[6], 31u));
    s4 = gf2_add((dst[4] + c) * ((src[4] << 1) | 1ULL), rotr64(src[7], 37u));
    s5 = gf2_add((dst[5] + c) * ((src[5] << 1) | 1ULL), rotr64(src[0], 41u));
    s6 = gf2_add((dst[6] + c) * ((src[6] << 1) | 1ULL), rotr64(src[1], 47u));
    s7 = gf2_add((dst[7] + c) * ((src[7] << 1) | 1ULL), rotr64(src[2], 53u));

    arx_g(&s0, &s2, &s4, &s6);
    arx_g(&s1, &s3, &s5, &s7);
    arx_g(&s0, &s3, &s4, &s7);
    arx_g(&s1, &s2, &s5, &s6);

    s0 = gf2_poly_mix(s0);
    s1 = gf2_poly_mix(s1);
    s2 = gf2_poly_mix(s2);
    s3 = gf2_poly_mix(s3);
    s4 = gf2_poly_mix(s4);
    s5 = gf2_poly_mix(s5);
    s6 = gf2_poly_mix(s6);
    s7 = gf2_poly_mix(s7);

    arx_g(&s0, &s2, &s4, &s6);
    arx_g(&s1, &s3, &s5, &s7);
    arx_g(&s0, &s3, &s4, &s7);
    arx_g(&s1, &s2, &s5, &s6);

    dst[0] = s0;
    dst[1] = s1;
    dst[2] = s2;
    dst[3] = s3;
    dst[4] = s4;
    dst[5] = s5;
    dst[6] = s6;
    dst[7] = s7;
}

void quentra_asm_permute_block(
    uint64_t state[QUENTRA_BLOCK_WORDS],
    const uint64_t round_keys[QUENTRA_BLOCK_WORDS],
    uint32_t rounds
) {
    uint64_t s0;
    uint64_t s1;
    uint64_t s2;
    uint64_t s3;
    uint64_t s4;
    uint64_t s5;
    uint64_t s6;
    uint64_t s7;
    uint64_t l_prev = 0x6A09E667F3BCC908ULL;
    uint64_t l_curr = 0x9E3779B97F4A7C15ULL;
    const uint64_t irr_sqrt3 = 0xBB67AE8584CAA73BULL;
    const uint64_t irr_pi = 0x243F6A8885A308D3ULL;
    const uint64_t irr_e = 0xB7E151628AED2A6BULL;
    uint32_t r;

    if (state == NULL || round_keys == NULL || rounds == 0u) {
        return;
    }

    s0 = gf2_add(state[0], irr_sqrt3);
    s1 = state[1] + l_prev;
    s2 = gf2_add(state[2], irr_pi);
    s3 = state[3] + l_curr;
    s4 = gf2_add(state[4], irr_e);
    s5 = state[5];
    s6 = state[6];
    s7 = state[7];

    for (r = 0u; r < rounds; ++r) {
        uint64_t rc;
        uint64_t phase_mask;
        unsigned int shift;

        rc = (l_curr + l_prev + irr_pi) * irr_sqrt3;
        l_prev = l_curr;
        l_curr = rc;

        s0 = gf2_add(s0, gf2_add(round_keys[0], rc));
        s1 += round_keys[1];
        s2 = gf2_add(s2, round_keys[2]);
        s3 += round_keys[3];
        s4 = gf2_add(s4, gf2_add(round_keys[4], rotr64(rc, 21u)));
        s5 += round_keys[5];
        s6 = gf2_add(s6, round_keys[6]);
        s7 += round_keys[7];

        arx_g(&s0, &s2, &s4, &s6);
        arx_g(&s1, &s3, &s5, &s7);

        shift = (unsigned int)((rc >> 58) | 1u);
        phase_mask = gf2_add(rc, round_keys[3]);

        qcrf_step(&s0, s1, s2, s3, phase_mask, rc, shift);
        qcrf_step(&s2, s3, s4, s5, phase_mask, rc, shift);
        qcrf_step(&s4, s5, s6, s7, phase_mask, rc, shift);
        qcrf_step(&s6, s7, s0, s1, phase_mask, rc, shift);

        s0 = gf2_add(s0, (~s1) & s2);
        s3 = gf2_add(s3, (~s4) & s5);
        s6 = gf2_add(s6, (~s7) & s0);
        s1 = gf2_add(s1, (~s2) & s3);
        s4 = gf2_add(s4, (~s5) & s6);
        s7 = gf2_add(s7, (~s0) & s1);
        s2 = gf2_add(s2, (~s3) & s4);
        s5 = gf2_add(s5, (~s6) & s7);

        arx_g(&s0, &s3, &s4, &s7);
        arx_g(&s1, &s2, &s5, &s6);
    }

    state[0] = s0;
    state[1] = s1;
    state[2] = s2;
    state[3] = s3;
    state[4] = s4;
    state[5] = s5;
    state[6] = s6;
    state[7] = s7;
}
