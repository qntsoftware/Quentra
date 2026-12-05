#include "quentra_abi.h"

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

namespace {

uint64_t diff_u64(uint64_t a, uint64_t b) noexcept {
    return (a | b) - (a & b);
}

uint8_t diff_u8(uint8_t a, uint8_t b) noexcept {
    return static_cast<uint8_t>((a | b) - (a & b));
}

int popcount64(uint64_t x) noexcept {
    int c = 0;
    while (x != 0u) {
        c += static_cast<int>(x & 1u);
        x >>= 1u;
    }
    return c;
}

int popcount_buf(const uint8_t *a, const uint8_t *b, size_t len) noexcept {
    int total = 0;
    for (size_t i = 0u; i < len; ++i) {
        uint8_t d = diff_u8(a[i], b[i]);
        while (d != 0u) {
            total += static_cast<int>(d & 1u);
            d >>= 1u;
        }
    }
    return total;
}

bool test_roundtrip_120b() {
    uint8_t key[QUENTRA_MASTER_KEY_LEN];
    uint8_t salt[QUENTRA_SALT_LEN];
    uint8_t nonce[QUENTRA_NONCE_LEN];
    for (size_t i = 0u; i < QUENTRA_MASTER_KEY_LEN; ++i) key[i] = static_cast<uint8_t>(0x10u + i);
    for (size_t i = 0u; i < QUENTRA_SALT_LEN; ++i) salt[i] = static_cast<uint8_t>(0x30u + i);
    for (size_t i = 0u; i < QUENTRA_NONCE_LEN; ++i) nonce[i] = static_cast<uint8_t>(0x70u + i);

    const uint8_t aad[8] = {'Q', 'T', 'R', '-', 'A', 'A', 'D', '1'};
    const uint8_t pt[16] = {
        'Q', 'u', 'e', 'n', 't', 'r', 'a', '-',
        'P', 'Q', 'C', '-', '2', '0', '2', '6'
    };

    quentra_ctx_t *ctx = nullptr;
    if (quentra_ctx_create(QUENTRA_PROFILE_HYBRID_EXPERIMENTAL, key, sizeof(key), &ctx) != QUENTRA_OK) {
        return false;
    }

    uint8_t packet[120] = {};
    size_t packet_len = 0u;
    if (quentra_ctx_seal(ctx, salt, nonce, aad, sizeof(aad), pt, sizeof(pt), packet, sizeof(packet), &packet_len) != QUENTRA_OK) {
        quentra_ctx_destroy(ctx);
        return false;
    }
    if (packet_len != 120u) {
        quentra_ctx_destroy(ctx);
        return false;
    }
    if (packet[0] != 0x51u || packet[1] != 0x54u || packet[2] != 0x52u || packet[3] != 0x31u) {
        quentra_ctx_destroy(ctx);
        return false;
    }

    uint8_t out_pt[16] = {};
    size_t out_pt_len = 0u;
    const quentra_status_t st = quentra_ctx_open(ctx, packet, packet_len, aad, sizeof(aad), out_pt, sizeof(out_pt), &out_pt_len);
    quentra_ctx_destroy(ctx);

    return (st == QUENTRA_OK) && (out_pt_len == sizeof(pt)) && (std::memcmp(pt, out_pt, sizeof(pt)) == 0);
}

bool test_avalanche_qcrf() {
    uint64_t rk[QUENTRA_BLOCK_WORDS] = {
        0x1122334455667788ULL, 0x99AABBCCDDEEFF00ULL,
        0x0F1E2D3C4B5A6978ULL, 0x8796A5B4C3D2E1F0ULL,
        0x243F6A8885A308D3ULL, 0x13198A2E03707344ULL,
        0xA4093822299F31D0ULL, 0x082EFA98EC4E6C89ULL
    };
    uint64_t s1[QUENTRA_BLOCK_WORDS] = {};
    uint64_t s2[QUENTRA_BLOCK_WORDS] = {};
    s2[0] = 1ULL;

    quentra_asm_permute_block(s1, rk, 16u);
    quentra_asm_permute_block(s2, rk, 16u);

    int diff_bits = 0;
    for (size_t i = 0u; i < QUENTRA_BLOCK_WORDS; ++i) {
        diff_bits += popcount64(diff_u64(s1[i], s2[i]));
    }
    const double pct = (static_cast<double>(diff_bits) * 100.0) / 512.0;
    std::printf("[AVALANCHE] 1-bit input flip -> %d / 512 bits changed (%.2f%%)\n", diff_bits, pct);

    return diff_bits >= 210 && diff_bits <= 302;
}

bool test_verify_before_decrypt_and_wrong_key() {
    uint8_t key1[QUENTRA_MASTER_KEY_LEN] = {};
    uint8_t key2[QUENTRA_MASTER_KEY_LEN] = {};
    uint8_t salt[QUENTRA_SALT_LEN] = {};
    uint8_t nonce[QUENTRA_NONCE_LEN] = {};
    key1[0] = 0x5Au;
    key2[0] = 0x5Bu;
    salt[0] = 0x01u;
    nonce[0] = 0x02u;

    const uint8_t pt[32] = {'S', 'E', 'C', 'R', 'E', 'T', '-', 'D', 'A', 'T', 'A', '-', 'T', 'E', 'S', 'T'};
    quentra_ctx_t *ctx1 = nullptr;
    quentra_ctx_t *ctx2 = nullptr;
    quentra_ctx_create(QUENTRA_PROFILE_HYBRID_EXPERIMENTAL, key1, sizeof(key1), &ctx1);
    quentra_ctx_create(QUENTRA_PROFILE_HYBRID_EXPERIMENTAL, key2, sizeof(key2), &ctx2);

    uint8_t packet[136] = {};
    size_t packet_len = 0u;
    quentra_ctx_seal(ctx1, salt, nonce, nullptr, 0u, pt, sizeof(pt), packet, sizeof(packet), &packet_len);

    uint8_t canary[32];
    std::memset(canary, 0xAA, sizeof(canary));
    size_t out_len = 0u;

    packet[QUENTRA_HEADER_LEN + 3u] = diff_u8(packet[QUENTRA_HEADER_LEN + 3u], 0x01u);
    const quentra_status_t st_tamper = quentra_ctx_open(ctx1, packet, packet_len, nullptr, 0u, canary, sizeof(canary), &out_len);
    packet[QUENTRA_HEADER_LEN + 3u] = diff_u8(packet[QUENTRA_HEADER_LEN + 3u], 0x01u);

    bool canary_intact = true;
    for (uint8_t b : canary) {
        if (b != 0xAAu) {
            canary_intact = false;
        }
    }

    const quentra_status_t st_wrong_key = quentra_ctx_open(ctx2, packet, packet_len, nullptr, 0u, canary, sizeof(canary), &out_len);

    quentra_ctx_destroy(ctx1);
    quentra_ctx_destroy(ctx2);

    return (st_tamper == QUENTRA_ERR_AUTH_FAILED) &&
           canary_intact &&
           (st_wrong_key == QUENTRA_ERR_AUTH_FAILED);
}

bool test_nonce_reuse_and_wasm_bridge() {
    uint8_t key[QUENTRA_MASTER_KEY_LEN] = {};
    uint8_t entropy[56] = {};
    key[0] = 0x99u;
    entropy[32] = 0x42u;

    quentra_ctx_t *ctx = nullptr;
    quentra_ctx_create(QUENTRA_PROFILE_WASM_LIGHT, key, sizeof(key), &ctx);

    const uint8_t msg[16] = {'W', 'A', 'S', 'M', '-', 'S', 'A', 'N', 'D', 'B', 'O', 'X', '-', '0', '0', '1'};
    uint8_t *pkt = quentra_wasm_alloc(120u);
    if (pkt == nullptr) {
        quentra_ctx_destroy(ctx);
        return false;
    }

    size_t pkt_len = 0u;
    const quentra_status_t s1 = quentra_wasm_seal_with_entropy(ctx, entropy, nullptr, 0u, msg, sizeof(msg), pkt, 120u, &pkt_len);
    const quentra_status_t s2 = quentra_wasm_seal_with_entropy(ctx, entropy, nullptr, 0u, msg, sizeof(msg), pkt, 120u, &pkt_len);

    quentra_wasm_free(pkt, 120u);
    quentra_ctx_destroy(ctx);

    return (s1 == QUENTRA_OK) && (s2 == QUENTRA_ERR_NONCE_REUSE);
}

bool test_ciphertext_avalanche() {
    uint8_t key[QUENTRA_MASTER_KEY_LEN] = {};
    uint8_t salt[QUENTRA_SALT_LEN] = {};
    uint8_t nonce1[QUENTRA_NONCE_LEN] = {};
    uint8_t nonce2[QUENTRA_NONCE_LEN] = {};
    nonce2[0] = 1u;

    const uint8_t pt[64] = {};
    uint8_t pkt1[168] = {};
    uint8_t pkt2[168] = {};
    size_t len1 = 0u;
    size_t len2 = 0u;

    quentra_ctx_t *ctx = nullptr;
    quentra_ctx_create(QUENTRA_PROFILE_PQ_STANDARD, key, sizeof(key), &ctx);
    quentra_ctx_seal(ctx, salt, nonce1, nullptr, 0u, pt, sizeof(pt), pkt1, sizeof(pkt1), &len1);
    quentra_ctx_seal(ctx, salt, nonce2, nullptr, 0u, pt, sizeof(pt), pkt2, sizeof(pkt2), &len2);
    quentra_ctx_destroy(ctx);

    const int ct_diff = popcount_buf(pkt1 + QUENTRA_HEADER_LEN, pkt2 + QUENTRA_HEADER_LEN, 64u);
    const double pct = (static_cast<double>(ct_diff) * 100.0) / 512.0;
    std::printf("[AEAD AVALANCHE] 1-bit nonce flip -> %d / 512 ciphertext bits changed (%.2f%%)\n", ct_diff, pct);

    return ct_diff >= 210 && ct_diff <= 302;
}

bool test_chunked_stream_and_epoch_rotation() {
    uint8_t key[QUENTRA_MASTER_KEY_LEN];
    uint8_t salt[QUENTRA_SALT_LEN];
    uint8_t base_nonce[QUENTRA_NONCE_LEN];
    for (size_t i = 0u; i < QUENTRA_MASTER_KEY_LEN; ++i) key[i] = static_cast<uint8_t>(0xA0u + i);
    for (size_t i = 0u; i < QUENTRA_SALT_LEN; ++i) salt[i] = static_cast<uint8_t>(0x20u + i);
    for (size_t i = 0u; i < QUENTRA_NONCE_LEN; ++i) base_nonce[i] = static_cast<uint8_t>(0x50u + i);

    uint8_t payload[40];
    for (size_t i = 0u; i < 40u; ++i) payload[i] = static_cast<uint8_t>(i + 1u);

    quentra_ctx_t *ctx = nullptr;
    quentra_ctx_create(QUENTRA_PROFILE_HYBRID_EXPERIMENTAL, key, sizeof(key), &ctx);

    quentra_stream_t *enc = nullptr;
    if (quentra_stream_create(ctx, salt, base_nonce, 2ULL, 1, &enc) != QUENTRA_OK) {
        quentra_ctx_destroy(ctx);
        return false;
    }

    std::vector<uint8_t> c0(120u);
    std::vector<uint8_t> c1(120u);
    std::vector<uint8_t> c2(112u);
    size_t l0 = 0u;
    size_t l1 = 0u;
    size_t l2 = 0u;

    const uint8_t aad[4] = {'S', 'T', 'R', 'M'};
    if (quentra_stream_push_chunk(enc, aad, sizeof(aad), payload, 16u, 0, c0.data(), c0.size(), &l0) != QUENTRA_OK) {
        return false;
    }
    uint64_t ep_after_0 = 99u;
    quentra_stream_epoch(enc, &ep_after_0);

    if (quentra_stream_push_chunk(enc, aad, sizeof(aad), payload + 16u, 16u, 0, c1.data(), c1.size(), &l1) != QUENTRA_OK) {
        return false;
    }
    uint64_t ep_after_1 = 99u;
    quentra_stream_epoch(enc, &ep_after_1);

    if (quentra_stream_push_chunk(enc, aad, sizeof(aad), payload + 32u, 8u, 1, c2.data(), c2.size(), &l2) != QUENTRA_OK) {
        return false;
    }

    uint8_t extra[104] = {};
    size_t lextra = 0u;
    const quentra_status_t st_after_final = quentra_stream_push_chunk(enc, nullptr, 0u, nullptr, 0u, 1, extra, sizeof(extra), &lextra);
    const quentra_status_t st_enc_fin = quentra_stream_finish(enc);

    quentra_stream_t *dec = nullptr;
    quentra_stream_create(ctx, salt, base_nonce, 2ULL, 0, &dec);

    uint8_t recovered[40] = {};
    size_t out_len = 0u;
    int is_fin = 0;

    if (quentra_stream_pull_chunk(dec, c0.data(), l0, aad, sizeof(aad), recovered, 16u, &out_len, &is_fin) != QUENTRA_OK || is_fin != 0) {
        return false;
    }
    const quentra_status_t st_trunc = quentra_stream_finish(dec);

    uint8_t seq_canary[16];
    std::memset(seq_canary, 0xAA, sizeof(seq_canary));
    const quentra_status_t st_reorder = quentra_stream_pull_chunk(dec, c2.data(), l2, aad, sizeof(aad), seq_canary, 16u, &out_len, &is_fin);
    bool seq_canary_ok = true;
    for (uint8_t b : seq_canary) {
        if (b != 0xAAu) {
            seq_canary_ok = false;
        }
    }

    if (quentra_stream_pull_chunk(dec, c1.data(), l1, aad, sizeof(aad), recovered + 16u, 16u, &out_len, &is_fin) != QUENTRA_OK || is_fin != 0) {
        return false;
    }

    uint64_t dec_ep = 99u;
    quentra_stream_epoch(dec, &dec_ep);

    c2[7] = diff_u8(c2[7], static_cast<uint8_t>(QUENTRA_FLAG_STREAM_FINAL));
    const quentra_status_t st_fake_nonfinal = quentra_stream_pull_chunk(dec, c2.data(), l2, aad, sizeof(aad), recovered + 32u, 8u, &out_len, &is_fin);
    c2[7] = diff_u8(c2[7], static_cast<uint8_t>(QUENTRA_FLAG_STREAM_FINAL));

    if (quentra_stream_pull_chunk(dec, c2.data(), l2, aad, sizeof(aad), recovered + 32u, 8u, &out_len, &is_fin) != QUENTRA_OK || is_fin != 1) {
        return false;
    }
    const quentra_status_t st_dec_fin = quentra_stream_finish(dec);

    quentra_stream_destroy(enc);
    quentra_stream_destroy(dec);
    quentra_ctx_destroy(ctx);

    std::printf("[STREAM EPOCH] epoch0=%llu -> epoch_after_chunk1=%llu, dec_epoch=%llu\n",
                static_cast<unsigned long long>(ep_after_0),
                static_cast<unsigned long long>(ep_after_1),
                static_cast<unsigned long long>(dec_ep));

    return (ep_after_0 == 0ULL) &&
           (ep_after_1 == 1ULL) &&
           (dec_ep == 1ULL) &&
           (st_after_final == QUENTRA_ERR_STREAM_FINALIZED) &&
           (st_enc_fin == QUENTRA_OK) &&
           (st_trunc == QUENTRA_ERR_STREAM_TRUNCATED) &&
           (st_reorder == QUENTRA_ERR_STREAM_SEQUENCE) &&
           seq_canary_ok &&
           (st_fake_nonfinal == QUENTRA_ERR_AUTH_FAILED) &&
           (st_dec_fin == QUENTRA_OK) &&
           (std::memcmp(payload, recovered, 40u) == 0);
}

bool test_dual_ring_diffuse_mix_sensitivity() {
    uint64_t total_diff = 0ULL;
    const uint32_t trials = 64u;
    for (uint32_t t = 0u; t < trials; ++t) {
        uint64_t a[QUENTRA_BLOCK_WORDS] = {1ULL, 2ULL, 3ULL, 4ULL, 5ULL, 6ULL, 7ULL, 8ULL};
        uint64_t b[QUENTRA_BLOCK_WORDS] = {1ULL, 2ULL, 3ULL, 4ULL, 5ULL, 6ULL, 7ULL, 8ULL};
        uint64_t src1[QUENTRA_BLOCK_WORDS] = {
            0x6A09E667F3BCC908ULL, 0xBB67AE8584CAA73BULL,
            0x3C6EF372FE94F82BULL, 0xA54FF53A5F1D36F1ULL,
            0x510E527FADE682D1ULL, 0x9B05688C2B3E6C1FULL,
            0x1F83D9ABFB41BD6BULL, 0x5BE0CD19137E2179ULL
        };
        uint64_t src2[QUENTRA_BLOCK_WORDS];
        std::memcpy(src2, src1, sizeof(src2));
        const size_t word_idx = static_cast<size_t>(t & 7u);
        const unsigned int bit_idx = static_cast<unsigned int>((t * 9u) & 63u);
        src2[word_idx] = diff_u64(src2[word_idx], 1ULL << bit_idx);

        quentra_asm_diffuse_mix(a, src1);
        quentra_asm_diffuse_mix(b, src2);

        for (size_t i = 0u; i < QUENTRA_BLOCK_WORDS; ++i) {
            total_diff += static_cast<uint64_t>(popcount64(diff_u64(a[i], b[i])));
        }
    }
    const double mean_bits = static_cast<double>(total_diff) / static_cast<double>(trials);
    const double pct = (mean_bits * 100.0) / 512.0;
    std::printf("[DIFFUSE AVALANCHE] 64-trial mean 1-bit flip -> %.2f / 512 bits changed (%.2f%%)\n", mean_bits, pct);
    return mean_bits >= 240.0 && mean_bits <= 272.0;
}

bool test_stage7_linked_modules_chain() {
    uint64_t w1[QUENTRA_BLOCK_WORDS] = {11ULL, 22ULL, 33ULL, 44ULL, 55ULL, 66ULL, 77ULL, 88ULL};
    uint64_t w2[QUENTRA_BLOCK_WORDS] = {11ULL, 22ULL, 33ULL, 44ULL, 55ULL, 66ULL, 77ULL, 88ULL};
    quentra_lane_weave_round(w1, 0x1020304050607080ULL, 1ULL);
    quentra_lane_weave_round(w2, 0x1020304050607081ULL, 1ULL);

    int weave_diff = 0;
    for (size_t i = 0u; i < QUENTRA_BLOCK_WORDS; ++i) {
        weave_diff += popcount64(diff_u64(w1[i], w2[i]));
    }
    const double weave_pct = (static_cast<double>(weave_diff) * 100.0) / 512.0;
    std::printf("[LANE WEAVE] 1-bit salt flip -> %d / 512 bits changed (%.2f%%)\n", weave_diff, weave_pct);

    uint8_t key[QUENTRA_MASTER_KEY_LEN] = {};
    uint8_t salt[QUENTRA_SALT_LEN] = {};
    uint8_t nonce[QUENTRA_NONCE_LEN] = {};
    key[0] = 0x3Cu;
    salt[0] = 0x7Au;
    nonce[0] = 0x91u;
    const uint8_t aad1[4] = {'A', 'A', 'D', '1'};
    const uint8_t aad2[4] = {'A', 'A', 'D', '2'};

    uint64_t enc1[QUENTRA_BLOCK_WORDS] = {};
    uint64_t mac1[QUENTRA_BLOCK_WORDS] = {};
    uint64_t enc2[QUENTRA_BLOCK_WORDS] = {};
    uint64_t mac2[QUENTRA_BLOCK_WORDS] = {};

    quentra_domain_bind_keys(key, QUENTRA_PROFILE_HYBRID_EXPERIMENTAL, salt, nonce, QUENTRA_FLAG_HAS_AAD, 0ULL, aad1, 4u, 16u, enc1, mac1);
    quentra_domain_bind_keys(key, QUENTRA_PROFILE_HYBRID_EXPERIMENTAL, salt, nonce, QUENTRA_FLAG_HAS_AAD, 0ULL, aad2, 4u, 16u, enc2, mac2);

    const bool aad_bound = (std::memcmp(enc1, enc2, sizeof(enc1)) != 0) &&
                           (std::memcmp(mac1, mac2, sizeof(mac1)) != 0);

    quentra_tag_chain_t c_gen{};
    uint8_t tag[QUENTRA_TAG_LEN] = {};
    const uint8_t msg[8] = {'C', 'H', 'A', 'I', 'N', '0', '0', '7'};
    quentra_tag_chain_init(&c_gen, mac1, 0x51545237ULL, 16u);
    quentra_tag_chain_absorb(&c_gen, 0x1111ULL, msg, sizeof(msg));
    quentra_tag_chain_finalize(&c_gen, 8ULL, 0ULL, 0ULL, tag);

    quentra_tag_chain_t c_ok{};
    quentra_tag_chain_init(&c_ok, mac1, 0x51545237ULL, 16u);
    quentra_tag_chain_absorb(&c_ok, 0x1111ULL, msg, sizeof(msg));
    const quentra_status_t st_ok = quentra_tag_chain_verify(&c_ok, 8ULL, 0ULL, 0ULL, tag);

    tag[0] = diff_u8(tag[0], 0x01u);
    quentra_tag_chain_t c_bad{};
    quentra_tag_chain_init(&c_bad, mac1, 0x51545237ULL, 16u);
    quentra_tag_chain_absorb(&c_bad, 0x1111ULL, msg, sizeof(msg));
    const quentra_status_t st_bad = quentra_tag_chain_verify(&c_bad, 8ULL, 0ULL, 0ULL, tag);

    return (weave_diff >= 180 && weave_diff <= 332) &&
           aad_bound &&
           (st_ok == QUENTRA_OK) &&
           (st_bad == QUENTRA_ERR_AUTH_FAILED);
}

bool test_keygen_csprng_and_kdf() {
    uint8_t k1[QUENTRA_MASTER_KEY_LEN] = {};
    uint8_t k2[QUENTRA_MASTER_KEY_LEN] = {};
    uint8_t s1[QUENTRA_SALT_LEN] = {};
    uint8_t s2[QUENTRA_SALT_LEN] = {};
    uint8_t n1[QUENTRA_NONCE_LEN] = {};
    uint8_t n2[QUENTRA_NONCE_LEN] = {};

    if (quentra_keygen_random_bundle(k1, s1, n1) != QUENTRA_OK) {
        return false;
    }
    if (quentra_keygen_random_bundle(k2, s2, n2) != QUENTRA_OK) {
        return false;
    }
    if (std::memcmp(k1, k2, sizeof(k1)) == 0 ||
        std::memcmp(s1, s2, sizeof(s1)) == 0 ||
        std::memcmp(n1, n2, sizeof(n1)) == 0) {
        return false;
    }

    const uint8_t secret[18] = {'Q', 'u', 'e', 'n', 't', 'r', 'a', '-', 'P', 'a', 's', 's', '-', '2', '0', '2', '6', '!'};
    const uint8_t dom1[4] = {'A', 'U', 'T', 'H'};
    const uint8_t dom2[4] = {'D', 'I', 'S', 'K'};
    uint8_t dk1[QUENTRA_MASTER_KEY_LEN] = {};
    uint8_t dk1_repeat[QUENTRA_MASTER_KEY_LEN] = {};
    uint8_t dk2[QUENTRA_MASTER_KEY_LEN] = {};
    uint8_t dk3[QUENTRA_MASTER_KEY_LEN] = {};

    if (quentra_keygen_derive_from_secret(secret, sizeof(secret), s1, dom1, sizeof(dom1), 64u, dk1) != QUENTRA_OK) {
        return false;
    }
    if (quentra_keygen_derive_from_secret(secret, sizeof(secret), s1, dom1, sizeof(dom1), 64u, dk1_repeat) != QUENTRA_OK) {
        return false;
    }
    if (quentra_keygen_derive_from_secret(secret, sizeof(secret), s1, dom2, sizeof(dom2), 64u, dk2) != QUENTRA_OK) {
        return false;
    }
    if (quentra_keygen_derive_from_secret(secret, sizeof(secret), s1, dom1, sizeof(dom1), 65u, dk3) != QUENTRA_OK) {
        return false;
    }

    if (std::memcmp(dk1, dk1_repeat, sizeof(dk1)) != 0 ||
        std::memcmp(dk1, dk2, sizeof(dk1)) == 0 ||
        std::memcmp(dk1, dk3, sizeof(dk1)) == 0) {
        return false;
    }

    quentra_ctx_t *ctx = nullptr;
    if (quentra_ctx_create(QUENTRA_PROFILE_PQ_STANDARD, dk1, sizeof(dk1), &ctx) != QUENTRA_OK) {
        return false;
    }

    const uint8_t pt[12] = {'K', 'E', 'Y', 'G', 'E', 'N', '-', 'C', 'H', 'E', 'C', 'K'};
    uint8_t pkt[116] = {};
    uint8_t out[12] = {};
    size_t pkt_len = 0u;
    size_t out_len = 0u;

    const quentra_status_t seal_st = quentra_ctx_seal(ctx, s1, n1, dom1, sizeof(dom1), pt, sizeof(pt), pkt, sizeof(pkt), &pkt_len);
    const quentra_status_t open_st = quentra_ctx_open(ctx, pkt, pkt_len, dom1, sizeof(dom1), out, sizeof(out), &out_len);
    quentra_ctx_destroy(ctx);
    quentra_secure_zero(dk1, sizeof(dk1));
    quentra_secure_zero(dk1_repeat, sizeof(dk1_repeat));
    quentra_secure_zero(dk2, sizeof(dk2));
    quentra_secure_zero(dk3, sizeof(dk3));

    return (seal_st == QUENTRA_OK) && (open_st == QUENTRA_OK) && (out_len == sizeof(pt)) && (std::memcmp(pt, out, sizeof(pt)) == 0);
}

bool test_aad_and_epoch_boundaries() {
    uint8_t key[QUENTRA_MASTER_KEY_LEN] = {};
    uint8_t salt[QUENTRA_SALT_LEN] = {};
    uint8_t n_base[QUENTRA_NONCE_LEN] = {};
    if (quentra_keygen_random_bundle(key, salt, n_base) != QUENTRA_OK) {
        return false;
    }

    quentra_ctx_t *ctx = nullptr;
    if (quentra_ctx_create(QUENTRA_PROFILE_HYBRID_EXPERIMENTAL, key, sizeof(key), &ctx) != QUENTRA_OK) {
        return false;
    }

    const size_t aad_sizes[6] = {0u, 1u, 31u, 32u, 33u, 64u};
    uint8_t pt_buf[64] = {};
    for (size_t i = 0u; i < 64u; ++i) {
        pt_buf[i] = static_cast<uint8_t>(i + 0x21u);
    }

    for (size_t idx = 0u; idx < 6u; ++idx) {
        uint8_t local_nonce[QUENTRA_NONCE_LEN];
        std::memcpy(local_nonce, n_base, sizeof(local_nonce));
        local_nonce[0] = static_cast<uint8_t>(local_nonce[0] + idx + 1u);

        const size_t alen = aad_sizes[idx];
        const size_t plen = aad_sizes[5u - idx];
        std::vector<uint8_t> aad(alen, static_cast<uint8_t>(0x40u + idx));
        std::vector<uint8_t> pkt(quentra_packet_required_size(static_cast<uint64_t>(plen)));
        std::vector<uint8_t> out(plen > 0u ? plen : 1u, 0xAAu);
        size_t pkt_len = 0u;
        size_t out_len = 0u;

        if (quentra_ctx_seal(ctx, salt, local_nonce, aad.empty() ? nullptr : aad.data(), alen, plen > 0u ? pt_buf : nullptr, plen, pkt.data(), pkt.size(), &pkt_len) != QUENTRA_OK) {
            quentra_ctx_destroy(ctx);
            return false;
        }
        if (quentra_ctx_open(ctx, pkt.data(), pkt_len, aad.empty() ? nullptr : aad.data(), alen, plen > 0u ? out.data() : nullptr, plen, &out_len) != QUENTRA_OK) {
            quentra_ctx_destroy(ctx);
            return false;
        }
        if (out_len != plen || (plen > 0u && std::memcmp(pt_buf, out.data(), plen) != 0)) {
            quentra_ctx_destroy(ctx);
            return false;
        }
    }

    uint8_t n_ep1[QUENTRA_NONCE_LEN];
    std::memcpy(n_ep1, n_base, sizeof(n_ep1));
    n_ep1[1] = static_cast<uint8_t>(n_ep1[1] + 77u);

    quentra_stream_t *enc1 = nullptr;
    quentra_stream_t *dec1 = nullptr;
    if (quentra_stream_create(ctx, salt, n_ep1, 1ULL, 1, &enc1) != QUENTRA_OK ||
        quentra_stream_create(ctx, salt, n_ep1, 1ULL, 0, &dec1) != QUENTRA_OK) {
        return false;
    }

    uint8_t p0[135] = {};
    uint8_t p1[136] = {};
    uint8_t p2[104] = {};
    size_t l0 = 0u;
    size_t l1 = 0u;
    size_t l2 = 0u;
    const uint8_t one_aad[1] = {'Z'};

    if (quentra_stream_push_chunk(enc1, one_aad, 1u, pt_buf, 31u, 0, p0, sizeof(p0), &l0) != QUENTRA_OK ||
        quentra_stream_push_chunk(enc1, nullptr, 0u, pt_buf + 31u, 32u, 0, p1, sizeof(p1), &l1) != QUENTRA_OK ||
        quentra_stream_push_chunk(enc1, nullptr, 0u, nullptr, 0u, 1, p2, sizeof(p2), &l2) != QUENTRA_OK) {
        return false;
    }

    uint64_t ep_enc = 0u;
    quentra_stream_epoch(enc1, &ep_enc);

    uint8_t r0[31] = {};
    uint8_t r1[32] = {};
    size_t rl0 = 0u;
    size_t rl1 = 0u;
    size_t rl2 = 0u;
    int f0 = 1;
    int f1 = 1;
    int f2 = 0;

    if (quentra_stream_pull_chunk(dec1, p0, l0, one_aad, 1u, r0, sizeof(r0), &rl0, &f0) != QUENTRA_OK ||
        quentra_stream_pull_chunk(dec1, p1, l1, nullptr, 0u, r1, sizeof(r1), &rl1, &f1) != QUENTRA_OK ||
        quentra_stream_pull_chunk(dec1, p2, l2, nullptr, 0u, nullptr, 0u, &rl2, &f2) != QUENTRA_OK) {
        return false;
    }
    uint64_t ep_dec = 0u;
    quentra_stream_epoch(dec1, &ep_dec);

    const quentra_status_t fin_st = quentra_stream_finish(dec1);
    quentra_stream_destroy(enc1);
    quentra_stream_destroy(dec1);

    uint8_t n_ep_big[QUENTRA_NONCE_LEN];
    std::memcpy(n_ep_big, n_base, sizeof(n_ep_big));
    n_ep_big[2] = static_cast<uint8_t>(n_ep_big[2] + 99u);
    quentra_stream_t *enc_big = nullptr;
    quentra_stream_create(ctx, salt, n_ep_big, 1000000ULL, 1, &enc_big);
    uint8_t pb[137] = {};
    size_t lpb = 0u;
    quentra_stream_push_chunk(enc_big, nullptr, 0u, pt_buf, 33u, 1, pb, sizeof(pb), &lpb);
    uint64_t ep_big = 99u;
    quentra_stream_epoch(enc_big, &ep_big);
    quentra_stream_destroy(enc_big);
    quentra_ctx_destroy(ctx);

    return (ep_enc == 2ULL) &&
           (ep_dec == 2ULL) &&
           (ep_big == 0ULL) &&
           (f0 == 0) && (f1 == 0) && (f2 == 1) &&
           (rl0 == 31u) && (rl1 == 32u) && (rl2 == 0u) &&
           (fin_st == QUENTRA_OK) &&
           (std::memcmp(pt_buf, r0, 31u) == 0) &&
           (std::memcmp(pt_buf + 31u, r1, 32u) == 0);
}

bool benchmark_stream_size(size_t total_mb) {
    const size_t chunk_sz = 65536u;
    const size_t total_bytes = total_mb * 1024u * 1024u;
    const size_t num_chunks = total_bytes / chunk_sz;

    uint8_t key[QUENTRA_MASTER_KEY_LEN] = {};
    uint8_t salt[QUENTRA_SALT_LEN] = {};
    uint8_t nonce[QUENTRA_NONCE_LEN] = {};
    if (quentra_keygen_random_bundle(key, salt, nonce) != QUENTRA_OK) {
        return false;
    }

    quentra_ctx_t *ctx = nullptr;
    quentra_ctx_create(QUENTRA_PROFILE_HYBRID_EXPERIMENTAL, key, sizeof(key), &ctx);
    quentra_stream_t *enc = nullptr;
    quentra_stream_t *dec = nullptr;
    quentra_stream_create(ctx, salt, nonce, 64ULL, 1, &enc);
    quentra_stream_create(ctx, salt, nonce, 64ULL, 0, &dec);

    std::vector<uint8_t> pt(chunk_sz, 0x5Au);
    std::vector<uint8_t> out(chunk_sz, 0u);
    std::vector<std::vector<uint8_t>> packets(num_chunks, std::vector<uint8_t>(quentra_packet_required_size(chunk_sz)));
    std::vector<size_t> pkt_lens(num_chunks, 0u);

    const auto t0 = std::chrono::steady_clock::now();
    for (size_t i = 0u; i < num_chunks; ++i) {
        const int is_fin = (i + 1u == num_chunks) ? 1 : 0;
        if (quentra_stream_push_chunk(enc, nullptr, 0u, pt.data(), chunk_sz, is_fin, packets[i].data(), packets[i].size(), &pkt_lens[i]) != QUENTRA_OK) {
            return false;
        }
    }
    const auto t1 = std::chrono::steady_clock::now();

    bool all_chunks_ok = true;
    for (size_t i = 0u; i < num_chunks; ++i) {
        size_t dec_len = 0u;
        int is_fin = 0;
        if (quentra_stream_pull_chunk(dec, packets[i].data(), pkt_lens[i], nullptr, 0u, out.data(), out.size(), &dec_len, &is_fin) != QUENTRA_OK) {
            return false;
        }
        if (dec_len != chunk_sz || std::memcmp(pt.data(), out.data(), chunk_sz) != 0) {
            all_chunks_ok = false;
        }
    }
    const auto t2 = std::chrono::steady_clock::now();

    const double enc_sec = std::chrono::duration<double>(t1 - t0).count();
    const double dec_sec = std::chrono::duration<double>(t2 - t1).count();
    const double enc_mbps = static_cast<double>(total_mb) / (enc_sec > 1e-9 ? enc_sec : 1e-9);
    const double dec_mbps = static_cast<double>(total_mb) / (dec_sec > 1e-9 ? dec_sec : 1e-9);

    std::printf("[BENCHMARK %zu MB] enc=%.2f MB/s (%.4fs), dec=%.2f MB/s (%.4fs)\n",
                total_mb, enc_mbps, enc_sec, dec_mbps, dec_sec);

    quentra_stream_destroy(enc);
    quentra_stream_destroy(dec);
    quentra_ctx_destroy(ctx);
    return all_chunks_ok;
}

bool test_orbital_key_1s_ttl_and_cross_device() {
    uint8_t base_key[QUENTRA_MASTER_KEY_LEN] = {};
    uint8_t salt[QUENTRA_SALT_LEN] = {};
    uint8_t nonce[QUENTRA_NONCE_LEN] = {};
    if (quentra_keygen_random_bundle(base_key, salt, nonce) != QUENTRA_OK) {
        return false;
    }

    quentra_orbital_ctx_t win_ctx{};
    win_ctx.platform_tag = 0x1122334455667788ULL;
    win_ctx.os_class = QUENTRA_OS_WINDOWS;
    win_ctx.target = QUENTRA_TARGET_DESKTOP;
    win_ctx.domain_id = 0xA1B2C3D4ULL;
    win_ctx.window_step = 1ULL;
    win_ctx.ttl_ms = 1000ULL;

    quentra_orbital_ctx_t droid_ctx{};
    droid_ctx.platform_tag = 0x8877665544332211ULL;
    droid_ctx.os_class = QUENTRA_OS_ANDROID;
    droid_ctx.target = QUENTRA_TARGET_MOBILE;
    droid_ctx.domain_id = 0xA1B2C3D4ULL;
    droid_ctx.window_step = 1ULL;
    droid_ctx.ttl_ms = 1000ULL;

    quentra_orbital_key_t orb_win{};
    quentra_orbital_key_t orb_droid{};
    if (quentra_orbital_derive_transient(base_key, salt, nonce, &win_ctx, 5000ULL, &orb_win) != QUENTRA_OK ||
        quentra_orbital_derive_transient(base_key, salt, nonce, &droid_ctx, 5000ULL, &orb_droid) != QUENTRA_OK) {
        return false;
    }

    const bool different_shapes = (std::memcmp(orb_win.device_repr, orb_droid.device_repr, 48u) != 0) &&
                                  (std::memcmp(orb_win.transient_key, base_key, QUENTRA_MASTER_KEY_LEN) != 0) &&
                                  (std::memcmp(orb_win.transient_key, orb_droid.transient_key, QUENTRA_MASTER_KEY_LEN) != 0);

    uint8_t resolved_win[QUENTRA_MASTER_KEY_LEN] = {};
    uint8_t resolved_droid[QUENTRA_MASTER_KEY_LEN] = {};
    if (quentra_orbital_resolve(&orb_win, 5500ULL, 0, resolved_win) != QUENTRA_OK ||
        quentra_orbital_resolve(&orb_droid, 5999ULL, 0, resolved_droid) != QUENTRA_OK) {
        return false;
    }
    const bool same_resolved = (std::memcmp(resolved_win, base_key, QUENTRA_MASTER_KEY_LEN) == 0) &&
                               (std::memcmp(resolved_droid, base_key, QUENTRA_MASTER_KEY_LEN) == 0);

    const uint32_t win_planets = orb_win.planet_count;
    const uint32_t win_len = orb_win.repr_len;
    const quentra_status_t exp_st = quentra_orbital_resolve(&orb_win, 6001ULL, 0, resolved_win);
    bool wiped_after_ttl = (orb_win.active == 0u) && (orb_win.planet_count == 0u);
    for (uint8_t b : orb_win.transient_key) {
        if (b != 0u) {
            wiped_after_ttl = false;
        }
    }

    std::printf("[ORBITAL] win(planets=%u,len=%u) vs android(planets=%u,len=%u), ttl_expired=%d\n",
                win_planets, win_len, orb_droid.planet_count, orb_droid.repr_len, static_cast<int>(exp_st));

    quentra_orbital_wipe(&orb_droid);
    quentra_secure_zero(resolved_win, sizeof(resolved_win));
    quentra_secure_zero(resolved_droid, sizeof(resolved_droid));
    quentra_secure_zero(base_key, sizeof(base_key));

    return different_shapes && same_resolved && (exp_st == QUENTRA_ERR_ORBITAL_EXPIRED) && wiped_after_ttl;
}

bool test_defense_agent_and_vault_workflow() {
    const uint8_t pass[16] = {'V', 'a', 'u', 'l', 't', '-', 'M', 'a', 's', 't', 'e', 'r', '!', '9', '9', '1'};
    const uint8_t dom[11] = {'g', 'i', 't', 'h', 'u', 'b', '.', 'c', 'o', 'm', '!'};
    const uint8_t secret[20] = {'t', 'o', 'k', 'e', 'n', '_', 'A', 'B', 'C', 'D', '1', '2', '3', '4', '5', '6', '7', '8', '9', '0'};

    uint8_t pkt[256] = {};
    size_t pkt_len = 0u;
    if (quentra_vault_seal_entry(
            QUENTRA_TARGET_PASSWORD_VAULT,
            pass, sizeof(pass),
            dom, sizeof(dom),
            secret, sizeof(secret),
            pkt, sizeof(pkt), &pkt_len) != QUENTRA_OK) {
        return false;
    }

    quentra_orbital_ctx_t orb_ctx{};
    orb_ctx.platform_tag = 0x5566778899AABBCCULL;
    orb_ctx.os_class = static_cast<uint32_t>(quentra_detect_os_class());
    orb_ctx.target = QUENTRA_TARGET_PASSWORD_VAULT;
    orb_ctx.domain_id = 0x7777ULL;
    orb_ctx.window_step = 1ULL;
    orb_ctx.ttl_ms = 1000ULL;

    quentra_defense_t *def = nullptr;
    if (quentra_defense_create(100u, &def) != QUENTRA_OK) {
        return false;
    }

    uint8_t opened[20] = {};
    size_t opened_len = 0u;
    if (quentra_vault_open_entry(
            QUENTRA_TARGET_PASSWORD_VAULT,
            pass, sizeof(pass),
            dom, sizeof(dom),
            pkt, pkt_len,
            &orb_ctx,
            10000ULL, 10250ULL,
            def,
            opened, sizeof(opened), &opened_len) != QUENTRA_OK) {
        quentra_defense_destroy(def);
        return false;
    }
    if (opened_len != sizeof(secret) || std::memcmp(secret, opened, sizeof(secret)) != 0) {
        quentra_defense_destroy(def);
        return false;
    }

    const quentra_status_t st_ttl = quentra_vault_open_entry(
        QUENTRA_TARGET_PASSWORD_VAULT,
        pass, sizeof(pass),
        dom, sizeof(dom),
        pkt, pkt_len,
        &orb_ctx,
        10000ULL, 11500ULL,
        def,
        opened, sizeof(opened), &opened_len
    );

    uint8_t canary[20];
    std::memset(canary, 0xAA, sizeof(canary));
    pkt[QUENTRA_HEADER_LEN + 2u] = diff_u8(pkt[QUENTRA_HEADER_LEN + 2u], 0x01u);
    const quentra_status_t st_bad1 = quentra_vault_open_entry(
        QUENTRA_TARGET_PASSWORD_VAULT,
        pass, sizeof(pass),
        dom, sizeof(dom),
        pkt, pkt_len,
        &orb_ctx,
        12000ULL, 12100ULL,
        def,
        canary, sizeof(canary), &opened_len
    );
    const quentra_status_t st_bad2 = quentra_vault_open_entry(
        QUENTRA_TARGET_PASSWORD_VAULT,
        pass, sizeof(pass),
        dom, sizeof(dom),
        pkt, pkt_len,
        &orb_ctx,
        12000ULL, 12150ULL,
        def,
        canary, sizeof(canary), &opened_len
    );
    const quentra_status_t st_locked = quentra_vault_open_entry(
        QUENTRA_TARGET_PASSWORD_VAULT,
        pass, sizeof(pass),
        dom, sizeof(dom),
        pkt, pkt_len,
        &orb_ctx,
        12000ULL, 12200ULL,
        def,
        canary, sizeof(canary), &opened_len
    );

    bool canary_ok = true;
    for (uint8_t b : canary) {
        if (b != 0xAAu) {
            canary_ok = false;
        }
    }

    quentra_defense_level_t lvl = QUENTRA_DEFENSE_NORMAL;
    uint32_t score = 0u;
    quentra_defense_status(def, &lvl, &score);
    quentra_defense_destroy(def);

    std::printf("[DEFENSE VAULT] os=%u, ttl_st=%d, bad1=%d, bad2=%d, locked=%d, score=%u, level=%d\n",
                static_cast<unsigned int>(quentra_detect_os_class()),
                static_cast<int>(st_ttl),
                static_cast<int>(st_bad1),
                static_cast<int>(st_bad2),
                static_cast<int>(st_locked),
                score,
                static_cast<int>(lvl));

    return (st_ttl == QUENTRA_ERR_ORBITAL_EXPIRED) &&
           (st_bad1 == QUENTRA_ERR_AUTH_FAILED) &&
           (st_bad2 == QUENTRA_ERR_AUTH_FAILED) &&
           (st_locked == QUENTRA_ERR_DEFENSE_LOCKED) &&
           (lvl == QUENTRA_DEFENSE_LOCKED) &&
           canary_ok;
}

bool test_deterministic_kat_vectors() {
    uint8_t key[QUENTRA_MASTER_KEY_LEN];
    uint8_t salt[QUENTRA_SALT_LEN];
    uint8_t nonce[QUENTRA_NONCE_LEN];
    for (size_t i = 0u; i < QUENTRA_MASTER_KEY_LEN; ++i) key[i] = static_cast<uint8_t>(i);
    for (size_t i = 0u; i < QUENTRA_SALT_LEN; ++i) salt[i] = static_cast<uint8_t>(0x80u + i);
    for (size_t i = 0u; i < QUENTRA_NONCE_LEN; ++i) nonce[i] = static_cast<uint8_t>(0x40u + i);

    const uint8_t pt[8] = {'K', 'A', 'T', '-', 'V', 'E', 'C', '1'};
    const uint8_t aad[4] = {'T', 'E', 'S', 'T'};

    uint8_t pkt_a[112] = {};
    uint8_t pkt_b[112] = {};
    size_t len_a = 0u;
    size_t len_b = 0u;

    quentra_ctx_t *ctx_a = nullptr;
    quentra_ctx_t *ctx_b = nullptr;
    quentra_ctx_create(QUENTRA_PROFILE_PQ_STANDARD, key, sizeof(key), &ctx_a);
    quentra_ctx_create(QUENTRA_PROFILE_PQ_STANDARD, key, sizeof(key), &ctx_b);
    quentra_ctx_seal(ctx_a, salt, nonce, aad, sizeof(aad), pt, sizeof(pt), pkt_a, sizeof(pkt_a), &len_a);
    quentra_ctx_seal(ctx_b, salt, nonce, aad, sizeof(aad), pt, sizeof(pt), pkt_b, sizeof(pkt_b), &len_b);
    quentra_ctx_destroy(ctx_a);
    quentra_ctx_destroy(ctx_b);

    uint64_t s1[QUENTRA_BLOCK_WORDS] = {1ULL, 2ULL, 3ULL, 4ULL, 5ULL, 6ULL, 7ULL, 8ULL};
    uint64_t s2[QUENTRA_BLOCK_WORDS] = {1ULL, 2ULL, 3ULL, 4ULL, 5ULL, 6ULL, 7ULL, 8ULL};
    const uint64_t rk[QUENTRA_BLOCK_WORDS] = {9ULL, 10ULL, 11ULL, 12ULL, 13ULL, 14ULL, 15ULL, 16ULL};
    quentra_asm_permute_block(s1, rk, 16u);
    quentra_asm_permute_block(s2, rk, 16u);

    std::printf("[KAT] pkt_len=%zu tag[0..3]=%02X%02X%02X%02X perm[0]=%016llX\n",
                len_a, pkt_a[80], pkt_a[81], pkt_a[82], pkt_a[83],
                static_cast<unsigned long long>(s1[0]));

    return (len_a == 112u) &&
           (len_b == 112u) &&
           (std::memcmp(pkt_a, pkt_b, 112u) == 0) &&
           (std::memcmp(s1, s2, sizeof(s1)) == 0);
}

bool test_e2ee_bidirectional_replay_reflection_and_skew() {
    uint8_t shared_secret[32];
    uint8_t salt[QUENTRA_SALT_LEN];
    if (quentra_csprng_bytes(shared_secret, sizeof(shared_secret)) != QUENTRA_OK ||
        quentra_csprng_bytes(salt, sizeof(salt)) != QUENTRA_OK) {
        return false;
    }

    quentra_e2ee_t *alice = nullptr;
    quentra_e2ee_t *bob = nullptr;
    if (quentra_e2ee_create(QUENTRA_PROFILE_PQ_STANDARD, shared_secret, sizeof(shared_secret), salt, 7001ULL, 101ULL, 202ULL, 2ULL, 5000ULL, &alice) != QUENTRA_OK ||
        quentra_e2ee_create(QUENTRA_PROFILE_PQ_STANDARD, shared_secret, sizeof(shared_secret), salt, 7001ULL, 202ULL, 101ULL, 2ULL, 5000ULL, &bob) != QUENTRA_OK) {
        return false;
    }

    quentra_defense_t *bob_def = nullptr;
    quentra_defense_create(150u, &bob_def);

    const uint8_t msg_ab1[14] = {'H', 'e', 'l', 'l', 'o', '-', 'B', 'o', 'b', '-', '0', '0', '0', '1'};
    const uint8_t msg_ab2[14] = {'H', 'e', 'l', 'l', 'o', '-', 'B', 'o', 'b', '-', '0', '0', '0', '2'};
    const uint8_t msg_ba1[14] = {'H', 'e', 'l', 'l', 'o', '-', 'A', 'l', 'i', '-', '0', '0', '0', '1'};
    const uint8_t web_aad[12] = {'h', 't', 't', 'p', 's', ':', '/', '/', 'q', 't', 'r', '1'};

    uint8_t wire_ab1[256] = {};
    uint8_t wire_ab2[256] = {};
    uint8_t wire_ba1[256] = {};
    size_t l_ab1 = 0u;
    size_t l_ab2 = 0u;
    size_t l_ba1 = 0u;

    if (quentra_e2ee_seal(alice, web_aad, sizeof(web_aad), 100000ULL, msg_ab1, sizeof(msg_ab1), wire_ab1, sizeof(wire_ab1), &l_ab1) != QUENTRA_OK ||
        quentra_e2ee_seal(alice, web_aad, sizeof(web_aad), 101200ULL, msg_ab2, sizeof(msg_ab2), wire_ab2, sizeof(wire_ab2), &l_ab2) != QUENTRA_OK ||
        quentra_e2ee_seal(bob, web_aad, sizeof(web_aad), 101500ULL, msg_ba1, sizeof(msg_ba1), wire_ba1, sizeof(wire_ba1), &l_ba1) != QUENTRA_OK) {
        return false;
    }

    uint8_t out[64] = {};
    size_t out_len = 0u;

    const quentra_status_t st_reflect = quentra_e2ee_open(alice, wire_ab1, l_ab1, web_aad, sizeof(web_aad), 100100ULL, nullptr, out, sizeof(out), &out_len);
    const quentra_status_t st_skew = quentra_e2ee_open(bob, wire_ab1, l_ab1, web_aad, sizeof(web_aad), 106000ULL, bob_def, out, sizeof(out), &out_len);

    if (quentra_e2ee_open(bob, wire_ab1, l_ab1, web_aad, sizeof(web_aad), 102000ULL, bob_def, out, sizeof(out), &out_len) != QUENTRA_OK ||
        out_len != sizeof(msg_ab1) || std::memcmp(msg_ab1, out, sizeof(msg_ab1)) != 0) {
        return false;
    }

    const quentra_status_t st_replay = quentra_e2ee_open(bob, wire_ab1, l_ab1, web_aad, sizeof(web_aad), 102050ULL, bob_def, out, sizeof(out), &out_len);

    if (quentra_e2ee_open(bob, wire_ab2, l_ab2, web_aad, sizeof(web_aad), 102100ULL, bob_def, out, sizeof(out), &out_len) != QUENTRA_OK ||
        out_len != sizeof(msg_ab2) || std::memcmp(msg_ab2, out, sizeof(msg_ab2)) != 0) {
        return false;
    }

    if (quentra_e2ee_open(alice, wire_ba1, l_ba1, web_aad, sizeof(web_aad), 102200ULL, nullptr, out, sizeof(out), &out_len) != QUENTRA_OK ||
        out_len != sizeof(msg_ba1) || std::memcmp(msg_ba1, out, sizeof(msg_ba1)) != 0) {
        return false;
    }

    uint64_t a_sep = 99u;
    uint64_t a_rep = 99u;
    uint64_t b_sep = 99u;
    uint64_t b_rep = 99u;
    quentra_e2ee_epochs(alice, &a_sep, &a_rep);
    quentra_e2ee_epochs(bob, &b_sep, &b_rep);

    quentra_defense_destroy(bob_def);
    quentra_e2ee_destroy(alice);
    quentra_e2ee_destroy(bob);
    quentra_secure_zero(shared_secret, sizeof(shared_secret));

    std::printf("[E2EE] reflect=%d skew=%d replay=%d epochs(A:%llu/%llu B:%llu/%llu)\n",
                static_cast<int>(st_reflect),
                static_cast<int>(st_skew),
                static_cast<int>(st_replay),
                static_cast<unsigned long long>(a_sep),
                static_cast<unsigned long long>(a_rep),
                static_cast<unsigned long long>(b_sep),
                static_cast<unsigned long long>(b_rep));

    return (st_reflect == QUENTRA_ERR_AUTH_FAILED) &&
           (st_skew == QUENTRA_ERR_ORBITAL_EXPIRED) &&
           (st_replay == QUENTRA_ERR_STREAM_SEQUENCE) &&
           (a_sep == 1ULL) && (b_rep == 1ULL);
}

bool test_defense_recovery_and_invalid_boundaries() {
    quentra_defense_t *def = nullptr;
    quentra_defense_create(60u, &def);
    const uint8_t good_tok[8] = {'R', 'E', 'C', '-', 'O', 'K', '!', '9'};
    const uint8_t bad_tok[8] = {'R', 'E', 'C', '-', 'B', 'A', 'D', '0'};

    (void)quentra_defense_record_event(def, QUENTRA_ERR_AUTH_FAILED, 0ULL, nullptr, nullptr);
    (void)quentra_defense_record_event(def, QUENTRA_ERR_AUTH_FAILED, 0ULL, nullptr, nullptr);
    quentra_defense_level_t lvl = QUENTRA_DEFENSE_NORMAL;
    quentra_defense_status(def, &lvl, nullptr);
    if (lvl != QUENTRA_DEFENSE_LOCKED) {
        quentra_defense_destroy(def);
        return false;
    }

    const quentra_status_t st_bad_rec = quentra_defense_recover_with_token(def, bad_tok, sizeof(bad_tok), good_tok, sizeof(good_tok));
    quentra_defense_status(def, &lvl, nullptr);
    const bool stayed_locked = (st_bad_rec == QUENTRA_ERR_AUTH_FAILED) && (lvl == QUENTRA_DEFENSE_LOCKED);

    const quentra_status_t st_ok_rec = quentra_defense_recover_with_token(def, good_tok, sizeof(good_tok), good_tok, sizeof(good_tok));
    uint32_t score_after = 99u;
    quentra_defense_status(def, &lvl, &score_after);
    quentra_defense_destroy(def);

    uint8_t bogus[104] = {};
    quentra_packet_view_t view{};
    const quentra_status_t st_trunc = quentra_envelope_decode(bogus, 50u, &view);
    const quentra_status_t st_magic = quentra_envelope_decode(bogus, sizeof(bogus), &view);
    bogus[0] = QUENTRA_MAGIC_0;
    bogus[1] = QUENTRA_MAGIC_1;
    bogus[2] = QUENTRA_MAGIC_2;
    bogus[3] = QUENTRA_MAGIC_3;
    bogus[4] = 0x7Fu;
    const quentra_status_t st_ver = quentra_envelope_decode(bogus, sizeof(bogus), &view);
    bogus[4] = QUENTRA_PROTOCOL_VERSION;
    bogus[5] = QUENTRA_PROFILE_HYBRID_EXPERIMENTAL;
    bogus[7] = 0x80u;
    const quentra_status_t st_flags = quentra_envelope_decode(bogus, sizeof(bogus), &view);

    return stayed_locked &&
           (st_ok_rec == QUENTRA_OK) &&
           (lvl == QUENTRA_DEFENSE_NORMAL) &&
           (score_after == 0u) &&
           (st_trunc == QUENTRA_ERR_TRUNCATED_PACKET) &&
           (st_magic == QUENTRA_ERR_INVALID_MAGIC) &&
           (st_ver == QUENTRA_ERR_UNSUPPORTED_VER) &&
           (st_flags == QUENTRA_ERR_INVALID_FLAGS);
}

bool test_unified_mesh_p2p_e2ee_and_lockdown() {
    uint8_t shared_secret[32];
    uint8_t salt[QUENTRA_SALT_LEN];
    if (quentra_csprng_bytes(shared_secret, sizeof(shared_secret)) != QUENTRA_OK ||
        quentra_csprng_bytes(salt, sizeof(salt)) != QUENTRA_OK) {
        return false;
    }

    quentra_unified_mesh_t *peer_a = nullptr;
    quentra_unified_mesh_t *peer_b = nullptr;
    if (quentra_unified_mesh_create(
            QUENTRA_PROFILE_PQ_STANDARD,
            shared_secret, sizeof(shared_secret), salt,
            9001ULL, 111ULL, 222ULL,
            0x1122334455667788ULL, QUENTRA_OS_WINDOWS,
            QUENTRA_WIDE_CHUNK_1M,
            2ULL, 5000ULL, 100u, &peer_a) != QUENTRA_OK) {
        return false;
    }
    if (quentra_unified_mesh_create(
            QUENTRA_PROFILE_PQ_STANDARD,
            shared_secret, sizeof(shared_secret), salt,
            9001ULL, 222ULL, 111ULL,
            0x8877665544332211ULL, QUENTRA_OS_ANDROID,
            QUENTRA_WIDE_CHUNK_1M,
            2ULL, 5000ULL, 100u, &peer_b) != QUENTRA_OK) {
        quentra_unified_mesh_destroy(peer_a);
        return false;
    }

    uint32_t a_pl = 0u, a_len = 0u, b_pl = 0u, b_len = 0u, a_win = 0u, b_win = 0u;
    quentra_unified_mesh_status(peer_a, nullptr, nullptr, nullptr, nullptr, &a_pl, &a_len, &a_win);
    quentra_unified_mesh_status(peer_b, nullptr, nullptr, nullptr, nullptr, &b_pl, &b_len, &b_win);

    const uint8_t aad[8] = {'P', '2', 'P', '-', 'M', 'E', 'S', 'H'};
    const uint8_t bad_aad[8] = {'P', '2', 'P', '-', 'F', 'A', 'K', 'E'};
    const uint8_t msg1[16] = {'P', '2', 'P', '-', 'A', '2', 'B', '-', 'M', 'S', 'G', '-', '0', '0', '0', '1'};
    const uint8_t msg2[16] = {'P', '2', 'P', '-', 'A', '2', 'B', '-', 'M', 'S', 'G', '-', '0', '0', '0', '2'};
    const uint8_t msg3[16] = {'P', '2', 'P', '-', 'B', '2', 'A', '-', 'R', 'E', 'P', '-', '0', '0', '0', '1'};

    uint8_t w1[256] = {}, w2[256] = {}, w3[256] = {};
    size_t lw1 = 0u, lw2 = 0u, lw3 = 0u;

    if (quentra_unified_mesh_seal(peer_a, aad, sizeof(aad), 200000ULL, msg1, sizeof(msg1), w1, sizeof(w1), &lw1) != QUENTRA_OK ||
        quentra_unified_mesh_seal(peer_a, aad, sizeof(aad), 200500ULL, msg2, sizeof(msg2), w2, sizeof(w2), &lw2) != QUENTRA_OK ||
        quentra_unified_mesh_seal(peer_b, aad, sizeof(aad), 200900ULL, msg3, sizeof(msg3), w3, sizeof(w3), &lw3) != QUENTRA_OK) {
        return false;
    }

    uint8_t canary[32];
    std::memset(canary, 0xAA, sizeof(canary));
    size_t out_len = 0u;

    const quentra_status_t st_reflect = quentra_unified_mesh_open(peer_a, w1, lw1, aad, sizeof(aad), 200200ULL, canary, sizeof(canary), &out_len);
    const quentra_status_t st_bad_aad = quentra_unified_mesh_open(peer_b, w1, lw1, bad_aad, sizeof(bad_aad), 201200ULL, canary, sizeof(canary), &out_len);

    bool canary_ok = true;
    for (uint8_t b : canary) {
        if (b != 0xAAu) {
            canary_ok = false;
        }
    }

    uint8_t dec[32] = {};
    if (quentra_unified_mesh_open(peer_b, w1, lw1, aad, sizeof(aad), 201200ULL, dec, sizeof(dec), &out_len) != QUENTRA_OK ||
        out_len != sizeof(msg1) || std::memcmp(msg1, dec, sizeof(msg1)) != 0) {
        return false;
    }

    const quentra_status_t st_replay = quentra_unified_mesh_open(peer_b, w1, lw1, aad, sizeof(aad), 201300ULL, canary, sizeof(canary), &out_len);

    if (quentra_unified_mesh_open(peer_b, w2, lw2, aad, sizeof(aad), 201400ULL, dec, sizeof(dec), &out_len) != QUENTRA_OK ||
        out_len != sizeof(msg2) || std::memcmp(msg2, dec, sizeof(msg2)) != 0) {
        return false;
    }

    if (quentra_unified_mesh_open(peer_a, w3, lw3, aad, sizeof(aad), 201500ULL, dec, sizeof(dec), &out_len) != QUENTRA_OK ||
        out_len != sizeof(msg3) || std::memcmp(msg3, dec, sizeof(msg3)) != 0) {
        return false;
    }

    uint64_t a_se = 0u, a_re = 0u, b_se = 0u, b_re = 0u;
    quentra_unified_mesh_status(peer_a, nullptr, nullptr, &a_se, &a_re, nullptr, nullptr, nullptr);
    quentra_unified_mesh_status(peer_b, nullptr, nullptr, &b_se, &b_re, nullptr, nullptr, nullptr);

    uint8_t forged[136];
    std::memcpy(forged, w2, 136u);
    forged[0] = 2u;
    forged[QUENTRA_E2EE_WIRE_OVERHEAD + QUENTRA_HEADER_LEN] = diff_u8(forged[QUENTRA_E2EE_WIRE_OVERHEAD + QUENTRA_HEADER_LEN], 0x01u);

    const quentra_status_t st_f1 = quentra_unified_mesh_open(peer_b, forged, 136u, aad, sizeof(aad), 201600ULL, canary, sizeof(canary), &out_len);
    const quentra_status_t st_f2 = quentra_unified_mesh_open(peer_b, forged, 136u, aad, sizeof(aad), 201650ULL, canary, sizeof(canary), &out_len);
    const quentra_status_t st_locked = quentra_unified_mesh_open(peer_b, forged, 136u, aad, sizeof(aad), 201700ULL, canary, sizeof(canary), &out_len);
    const quentra_status_t st_seal_locked = quentra_unified_mesh_seal(peer_b, aad, sizeof(aad), 201750ULL, msg3, sizeof(msg3), w3, sizeof(w3), &lw3);

    for (uint8_t b : canary) {
        if (b != 0xAAu) {
            canary_ok = false;
        }
    }

    quentra_defense_level_t b_lvl = QUENTRA_DEFENSE_NORMAL;
    uint32_t b_score = 0u;
    uint64_t b_se_after = 99u, b_re_after = 99u;
    quentra_unified_mesh_status(peer_b, &b_lvl, &b_score, &b_se_after, &b_re_after, nullptr, nullptr, nullptr);

    quentra_unified_mesh_destroy(peer_a);
    quentra_unified_mesh_destroy(peer_b);
    quentra_secure_zero(shared_secret, sizeof(shared_secret));

    std::printf("[UNIFIED MESH P2P] orbA=(%u,%u) orbB=(%u,%u) epochs=(A:%llu/%llu B:%llu/%llu) lock=(%d,%d,%d,%d) wiped_ep=(%llu,%llu)\n",
                a_pl, a_len, b_pl, b_len,
                static_cast<unsigned long long>(a_se), static_cast<unsigned long long>(a_re),
                static_cast<unsigned long long>(b_se), static_cast<unsigned long long>(b_re),
                static_cast<int>(st_f1), static_cast<int>(st_f2),
                static_cast<int>(st_locked), static_cast<int>(st_seal_locked),
                static_cast<unsigned long long>(b_se_after), static_cast<unsigned long long>(b_re_after));

    return (a_win == QUENTRA_WIDE_CHUNK_1M) &&
           (b_win == QUENTRA_WIDE_CHUNK_1M) &&
           (a_len != b_len || a_pl != b_pl) &&
           canary_ok &&
           (st_reflect == QUENTRA_ERR_AUTH_FAILED) &&
           (st_bad_aad == QUENTRA_ERR_AUTH_FAILED) &&
           (st_replay == QUENTRA_ERR_STREAM_SEQUENCE) &&
           (a_se == 1ULL) && (b_re == 1ULL) &&
           (st_f1 == QUENTRA_ERR_AUTH_FAILED) &&
           (st_f2 == QUENTRA_ERR_DEFENSE_LOCKED) &&
           (st_locked == QUENTRA_ERR_DEFENSE_LOCKED) &&
           (st_seal_locked == QUENTRA_ERR_DEFENSE_LOCKED) &&
           (b_lvl == QUENTRA_DEFENSE_LOCKED) &&
           (b_se_after == 0ULL) && (b_re_after == 0ULL);
}

bool test_wide_mesh_1mb_stream_window() {
    uint8_t secret[32];
    uint8_t salt[QUENTRA_SALT_LEN];
    if (quentra_csprng_bytes(secret, sizeof(secret)) != QUENTRA_OK ||
        quentra_csprng_bytes(salt, sizeof(salt)) != QUENTRA_OK) {
        return false;
    }

    quentra_unified_mesh_t *sender = nullptr;
    quentra_unified_mesh_t *receiver = nullptr;
    if (quentra_unified_mesh_create(
            QUENTRA_PROFILE_HYBRID_EXPERIMENTAL,
            secret, sizeof(secret), salt,
            8801ULL, 1000ULL, 2000ULL,
            0x0102030405060708ULL, QUENTRA_OS_LINUX,
            QUENTRA_WIDE_CHUNK_1M,
            4ULL, 10000ULL, 100u, &sender) != QUENTRA_OK ||
        quentra_unified_mesh_create(
            QUENTRA_PROFILE_HYBRID_EXPERIMENTAL,
            secret, sizeof(secret), salt,
            8801ULL, 2000ULL, 1000ULL,
            0x0807060504030201ULL, QUENTRA_OS_WINDOWS,
            QUENTRA_WIDE_CHUNK_1M,
            4ULL, 10000ULL, 100u, &receiver) != QUENTRA_OK) {
        return false;
    }

    const size_t sz_256k = 256u * 1024u;
    const size_t sz_1m = QUENTRA_WIDE_CHUNK_1M;
    std::vector<uint8_t> pt1(sz_256k, 0x3Bu);
    std::vector<uint8_t> pt2(sz_1m, 0x6Cu);
    std::vector<uint8_t> pkt1(quentra_packet_required_size(sz_256k));
    std::vector<uint8_t> pkt2(quentra_packet_required_size(sz_1m));
    std::vector<uint8_t> out1(sz_256k, 0u);
    std::vector<uint8_t> out2(sz_1m, 0u);
    size_t l1 = 0u, l2 = 0u, ol1 = 0u, ol2 = 0u;
    int fin1 = 1, fin2 = 0;

    std::vector<uint8_t> oversize(sz_1m + 1u, 0x11u);
    const quentra_status_t st_over = quentra_unified_mesh_stream_push(
        sender, nullptr, 0u, oversize.data(), oversize.size(), 0, pkt2.data(), pkt2.size(), &l2
    );

    const uint8_t stream_aad[6] = {'1', 'G', 'B', '+', 'W', 'N'};
    if (quentra_unified_mesh_stream_push(sender, stream_aad, sizeof(stream_aad), pt1.data(), pt1.size(), 0, pkt1.data(), pkt1.size(), &l1) != QUENTRA_OK ||
        quentra_unified_mesh_stream_push(sender, stream_aad, sizeof(stream_aad), pt2.data(), pt2.size(), 1, pkt2.data(), pkt2.size(), &l2) != QUENTRA_OK) {
        return false;
    }

    if (quentra_unified_mesh_stream_pull(receiver, pkt1.data(), l1, stream_aad, sizeof(stream_aad), 50000ULL, out1.data(), out1.size(), &ol1, &fin1) != QUENTRA_OK ||
        quentra_unified_mesh_stream_pull(receiver, pkt2.data(), l2, stream_aad, sizeof(stream_aad), 50100ULL, out2.data(), out2.size(), &ol2, &fin2) != QUENTRA_OK) {
        return false;
    }

    quentra_unified_mesh_destroy(sender);
    quentra_unified_mesh_destroy(receiver);
    quentra_secure_zero(secret, sizeof(secret));

    std::printf("[WIDE MESH 1MB WINDOW] state=1024-bit key=512-bit oversize=%d c1=%zuB c2=%zuB fin=(%d,%d)\n",
                static_cast<int>(st_over), ol1, ol2, fin1, fin2);

    return (st_over == QUENTRA_ERR_OVERFLOW) &&
           (ol1 == sz_256k) && (ol2 == sz_1m) &&
           (fin1 == 0) && (fin2 == 1) &&
           (std::memcmp(pt1.data(), out1.data(), sz_256k) == 0) &&
           (std::memcmp(pt2.data(), out2.data(), sz_1m) == 0);
}

bool test_stage12_audit_and_multi_p2p_isolation() {
    if (quentra_audit_ct_memcmp_matrix() != QUENTRA_OK ||
        quentra_audit_zeroize_roundtrip(256u) != QUENTRA_OK ||
        quentra_audit_orbital_ttl_bounds() != QUENTRA_OK) {
        return false;
    }

    uint8_t secret[32];
    uint8_t salt1[QUENTRA_SALT_LEN];
    uint8_t salt2[QUENTRA_SALT_LEN];
    if (quentra_csprng_bytes(secret, sizeof(secret)) != QUENTRA_OK ||
        quentra_csprng_bytes(salt1, sizeof(salt1)) != QUENTRA_OK ||
        quentra_csprng_bytes(salt2, sizeof(salt2)) != QUENTRA_OK) {
        return false;
    }

    quentra_unified_mesh_t *s1_a = nullptr, *s1_b = nullptr;
    quentra_unified_mesh_t *s2_a = nullptr, *s2_b = nullptr;
    if (quentra_unified_mesh_create(QUENTRA_PROFILE_PQ_STANDARD, secret, sizeof(secret), salt1, 1001ULL, 11ULL, 22ULL, 0x1111ULL, QUENTRA_OS_WINDOWS, QUENTRA_WIDE_CHUNK_64K, 8ULL, 5000ULL, 60u, &s1_a) != QUENTRA_OK ||
        quentra_unified_mesh_create(QUENTRA_PROFILE_PQ_STANDARD, secret, sizeof(secret), salt1, 1001ULL, 22ULL, 11ULL, 0x2222ULL, QUENTRA_OS_LINUX, QUENTRA_WIDE_CHUNK_64K, 8ULL, 5000ULL, 60u, &s1_b) != QUENTRA_OK ||
        quentra_unified_mesh_create(QUENTRA_PROFILE_PQ_STANDARD, secret, sizeof(secret), salt2, 2002ULL, 11ULL, 22ULL, 0x3333ULL, QUENTRA_OS_MACOS, QUENTRA_WIDE_CHUNK_64K, 8ULL, 5000ULL, 60u, &s2_a) != QUENTRA_OK ||
        quentra_unified_mesh_create(QUENTRA_PROFILE_PQ_STANDARD, secret, sizeof(secret), salt2, 2002ULL, 22ULL, 11ULL, 0x4444ULL, QUENTRA_OS_ANDROID, QUENTRA_WIDE_CHUNK_64K, 8ULL, 5000ULL, 60u, &s2_b) != QUENTRA_OK) {
        return false;
    }

    const uint8_t m1[12] = {'S', 'E', 'S', 'S', 'I', 'O', 'N', '-', 'O', 'N', 'E', '1'};
    const uint8_t m2[12] = {'S', 'E', 'S', 'S', 'I', 'O', 'N', '-', 'T', 'W', 'O', '2'};
    uint8_t w1[256] = {}, w2[256] = {};
    size_t lw1 = 0u, lw2 = 0u;
    if (quentra_unified_mesh_seal(s1_a, nullptr, 0u, 10000ULL, m1, sizeof(m1), w1, sizeof(w1), &lw1) != QUENTRA_OK ||
        quentra_unified_mesh_seal(s2_a, nullptr, 0u, 10000ULL, m2, sizeof(m2), w2, sizeof(w2), &lw2) != QUENTRA_OK) {
        return false;
    }

    uint8_t canary[32];
    std::memset(canary, 0xAA, sizeof(canary));
    size_t out_len = 0u;
    const quentra_status_t st_cross = quentra_unified_mesh_open(s2_b, w1, lw1, nullptr, 0u, 10050ULL, canary, sizeof(canary), &out_len);
    if (st_cross != QUENTRA_ERR_AUTH_FAILED ||
        quentra_audit_canary_untouched(canary, sizeof(canary), 0xAAu) != QUENTRA_OK) {
        return false;
    }

    uint8_t bad_pkt[256];
    std::memcpy(bad_pkt, w1, lw1);
    bad_pkt[QUENTRA_E2EE_WIRE_OVERHEAD + QUENTRA_HEADER_LEN] = diff_u8(bad_pkt[QUENTRA_E2EE_WIRE_OVERHEAD + QUENTRA_HEADER_LEN], 0x01u);
    (void)quentra_unified_mesh_open(s1_b, bad_pkt, lw1, nullptr, 0u, 10050ULL, canary, sizeof(canary), &out_len);
    (void)quentra_unified_mesh_open(s1_b, bad_pkt, lw1, nullptr, 0u, 10060ULL, canary, sizeof(canary), &out_len);

    quentra_defense_level_t lvl1 = QUENTRA_DEFENSE_NORMAL, lvl2 = QUENTRA_DEFENSE_NORMAL;
    quentra_unified_mesh_status(s1_b, &lvl1, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
    quentra_unified_mesh_status(s2_b, &lvl2, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);

    uint8_t dec2[32] = {};
    if (quentra_unified_mesh_open(s2_b, w2, lw2, nullptr, 0u, 10100ULL, dec2, sizeof(dec2), &out_len) != QUENTRA_OK ||
        out_len != sizeof(m2) || std::memcmp(m2, dec2, sizeof(m2)) != 0) {
        return false;
    }

    quentra_unified_mesh_destroy(s1_a);
    quentra_unified_mesh_destroy(s1_b);
    quentra_unified_mesh_destroy(s2_a);
    quentra_unified_mesh_destroy(s2_b);

    uint8_t salt_reinit[QUENTRA_SALT_LEN];
    if (quentra_csprng_bytes(salt_reinit, sizeof(salt_reinit)) != QUENTRA_OK) {
        return false;
    }
    quentra_unified_mesh_t *r_a = nullptr, *r_b = nullptr;
    if (quentra_unified_mesh_create(QUENTRA_PROFILE_PQ_STANDARD, secret, sizeof(secret), salt_reinit, 3003ULL, 11ULL, 22ULL, 0x5555ULL, QUENTRA_OS_WINDOWS, QUENTRA_WIDE_CHUNK_64K, 8ULL, 5000ULL, 100u, &r_a) != QUENTRA_OK ||
        quentra_unified_mesh_create(QUENTRA_PROFILE_PQ_STANDARD, secret, sizeof(secret), salt_reinit, 3003ULL, 22ULL, 11ULL, 0x6666ULL, QUENTRA_OS_LINUX, QUENTRA_WIDE_CHUNK_64K, 8ULL, 5000ULL, 100u, &r_b) != QUENTRA_OK) {
        return false;
    }

    uint8_t w_re[256] = {}, dec_re[32] = {};
    size_t lw_re = 0u;
    const bool reinit_ok =
        (quentra_unified_mesh_seal(r_a, nullptr, 0u, 20000ULL, m1, sizeof(m1), w_re, sizeof(w_re), &lw_re) == QUENTRA_OK) &&
        (quentra_unified_mesh_open(r_b, w_re, lw_re, nullptr, 0u, 20050ULL, dec_re, sizeof(dec_re), &out_len) == QUENTRA_OK) &&
        (out_len == sizeof(m1)) &&
        (std::memcmp(m1, dec_re, sizeof(m1)) == 0);

    quentra_unified_mesh_destroy(r_a);
    quentra_unified_mesh_destroy(r_b);
    quentra_secure_zero(secret, sizeof(secret));

    std::printf("[STAGE 12 AUDIT] cross=%d s1_lock=%d s2_lvl=%d reinit=%d\n",
                static_cast<int>(st_cross), static_cast<int>(lvl1), static_cast<int>(lvl2), reinit_ok ? 1 : 0);

    return (lvl1 == QUENTRA_DEFENSE_LOCKED) && (lvl2 == QUENTRA_DEFENSE_ELEVATED) && reinit_ok;
}

}

int main() {
    const bool r1 = test_roundtrip_120b();
    const bool r2 = test_avalanche_qcrf();
    const bool r3 = test_verify_before_decrypt_and_wrong_key();
    const bool r4 = test_nonce_reuse_and_wasm_bridge();
    const bool r5 = test_ciphertext_avalanche();
    const bool r6 = test_chunked_stream_and_epoch_rotation();
    const bool r7 = test_dual_ring_diffuse_mix_sensitivity();
    const bool r8 = test_stage7_linked_modules_chain();
    const bool r9 = test_keygen_csprng_and_kdf();
    const bool r10 = test_aad_and_epoch_boundaries();
    const bool r11 = test_orbital_key_1s_ttl_and_cross_device();
    const bool r12 = test_defense_agent_and_vault_workflow();
    const bool r13 = test_deterministic_kat_vectors();
    const bool r14 = test_e2ee_bidirectional_replay_reflection_and_skew();
    const bool r15 = test_defense_recovery_and_invalid_boundaries();
    const bool r16 = test_unified_mesh_p2p_e2ee_and_lockdown();
    const bool r17 = test_wide_mesh_1mb_stream_window();
    const bool r18 = test_stage12_audit_and_multi_p2p_isolation();
    const bool b1 = benchmark_stream_size(1u);
    const bool b16 = benchmark_stream_size(16u);

    std::printf("roundtrip_120b=%s\n", r1 ? "PASS" : "FAIL");
    std::printf("avalanche_qcrf=%s\n", r2 ? "PASS" : "FAIL");
    std::printf("verify_before_decrypt=%s\n", r3 ? "PASS" : "FAIL");
    std::printf("nonce_reuse_and_wasm=%s\n", r4 ? "PASS" : "FAIL");
    std::printf("ciphertext_avalanche=%s\n", r5 ? "PASS" : "FAIL");
    std::printf("chunked_stream_epoch=%s\n", r6 ? "PASS" : "FAIL");
    std::printf("dual_ring_diffuse=%s\n", r7 ? "PASS" : "FAIL");
    std::printf("stage7_linked_chain=%s\n", r8 ? "PASS" : "FAIL");
    std::printf("keygen_csprng_kdf=%s\n", r9 ? "PASS" : "FAIL");
    std::printf("aad_epoch_boundaries=%s\n", r10 ? "PASS" : "FAIL");
    std::printf("orbital_1s_ttl=%s\n", r11 ? "PASS" : "FAIL");
    std::printf("defense_vault_lock=%s\n", r12 ? "PASS" : "FAIL");
    std::printf("deterministic_kat=%s\n", r13 ? "PASS" : "FAIL");
    std::printf("e2ee_bidir_replay=%s\n", r14 ? "PASS" : "FAIL");
    std::printf("defense_recovery_bounds=%s\n", r15 ? "PASS" : "FAIL");
    std::printf("unified_mesh_p2p=%s\n", r16 ? "PASS" : "FAIL");
    std::printf("wide_mesh_1mb_window=%s\n", r17 ? "PASS" : "FAIL");
    std::printf("stage12_audit_isolation=%s\n", r18 ? "PASS" : "FAIL");
    std::printf("benchmark_1mb_16mb=%s\n", (b1 && b16) ? "PASS" : "FAIL");

    return (r1 && r2 && r3 && r4 && r5 && r6 && r7 && r8 && r9 && r10 && r11 && r12 && r13 && r14 && r15 && r16 && r17 && r18 && b1 && b16) ? 0 : 1;
}
