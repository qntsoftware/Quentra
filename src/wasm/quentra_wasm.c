#include "quentra_abi.h"

#include <stdlib.h>

#define QUENTRA_WASM_MAX_ALLOC ((size_t)QUENTRA_MAX_CIPHERTEXT_LEN + (size_t)QUENTRA_MIN_PACKET_LEN)

uint8_t *quentra_wasm_alloc(size_t size) {
    if (size == 0u || size > QUENTRA_WASM_MAX_ALLOC) {
        return NULL;
    }
    return (uint8_t *)calloc(1u, size);
}

void quentra_wasm_free(uint8_t *ptr, size_t size) {
    if (ptr == NULL) {
        return;
    }
    if (size > 0u) {
        quentra_secure_zero(ptr, size);
    }
    free(ptr);
}

quentra_status_t quentra_wasm_seal_with_entropy(
    quentra_ctx_t *ctx,
    const uint8_t *entropy_56b,
    const uint8_t *aad,
    size_t         aad_len,
    const uint8_t *plaintext,
    size_t         plaintext_len,
    uint8_t       *out_packet,
    size_t         out_packet_cap,
    size_t        *out_packet_len
) {
    if (ctx == NULL || entropy_56b == NULL || out_packet == NULL || out_packet_len == NULL) {
        return QUENTRA_ERR_INVALID_ARG;
    }

    return quentra_ctx_seal(
        ctx,
        entropy_56b,
        entropy_56b + QUENTRA_SALT_LEN,
        aad,
        aad_len,
        plaintext,
        plaintext_len,
        out_packet,
        out_packet_cap,
        out_packet_len
    );
}

quentra_status_t quentra_wasm_stream_create_with_entropy(
    quentra_ctx_t     *ctx,
    const uint8_t     *entropy_56b,
    uint64_t           epoch_interval,
    quentra_stream_t **out_stream
) {
    if (ctx == NULL || entropy_56b == NULL || out_stream == NULL) {
        return QUENTRA_ERR_INVALID_ARG;
    }

    return quentra_stream_create(
        ctx,
        entropy_56b,
        entropy_56b + QUENTRA_SALT_LEN,
        epoch_interval,
        1,
        out_stream
    );
}
