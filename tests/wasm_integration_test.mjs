import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { readFile } from "node:fs/promises";

if (!globalThis.crypto) {
    globalThis.crypto = webcrypto;
}

function resolveWasmApi(instance) {
    const raw = instance.wasmExports ?? instance.asm ?? instance;
    const fn = (name) => raw[name] ?? raw[`_${name}`] ?? instance[`_${name}`] ?? instance[name];
    const memory = instance.wasmMemory ?? raw.memory ?? instance.HEAPU8?.buffer;
    return { fn, memory };
}

function encodeCanonicalWebAad(origin, endpointPath, userId, timestampMs, requestNonce) {
    const enc = new TextEncoder();
    const oBytes = enc.encode(origin);
    const pBytes = enc.encode(endpointPath);
    const uBytes = enc.encode(userId);
    const totalLen = 4 + oBytes.byteLength + 4 + pBytes.byteLength + 4 + uBytes.byteLength + 8 + 4 + requestNonce.byteLength;
    const buf = new Uint8Array(totalLen);
    const view = new DataView(buf.buffer);
    let offset = 0;

    view.setUint32(offset, oBytes.byteLength, false);
    offset += 4;
    buf.set(oBytes, offset);
    offset += oBytes.byteLength;

    view.setUint32(offset, pBytes.byteLength, false);
    offset += 4;
    buf.set(pBytes, offset);
    offset += pBytes.byteLength;

    view.setUint32(offset, uBytes.byteLength, false);
    offset += 4;
    buf.set(uBytes, offset);
    offset += uBytes.byteLength;

    view.setBigUint64(offset, BigInt(Math.floor(timestampMs)), false);
    offset += 8;

    view.setUint32(offset, requestNonce.byteLength, false);
    offset += 4;
    buf.set(requestNonce, offset);
    return buf;
}

function getMemBuffer(memory) {
    return memory instanceof WebAssembly.Memory ? memory.buffer : memory;
}

function allocAndCopy(fn, memory, src) {
    const ptr = fn("quentra_wasm_alloc")(src.byteLength);
    assert.ok(ptr !== 0);
    const mem = new Uint8Array(getMemBuffer(memory));
    assert.ok(ptr + src.byteLength <= mem.byteLength);
    mem.set(src, ptr);
    return ptr;
}

async function runWasmIntegration() {
    const wasmModuleUrl = new URL("../build/quentra.mjs", import.meta.url);
    const { default: createQuentraModule } = await import(wasmModuleUrl.href);
    const instance = await createQuentraModule();
    const { fn, memory } = resolveWasmApi(instance);
    assert.ok(memory !== undefined);

    assert.equal(fn("quentra_audit_ct_memcmp_matrix")(), 0);
    assert.equal(fn("quentra_audit_zeroize_roundtrip")(256), 0);
    assert.equal(fn("quentra_audit_orbital_ttl_bounds")(), 0);

    const key = new Uint8Array(32);
    const entropy = new Uint8Array(56);
    const reqNonce = new Uint8Array(16);
    globalThis.crypto.getRandomValues(key);
    globalThis.crypto.getRandomValues(entropy);
    globalThis.crypto.getRandomValues(reqNonce);

    const keyPtr = allocAndCopy(fn, memory, key);
    const entPtr = allocAndCopy(fn, memory, entropy);
    const ctxOutPtr = fn("quentra_wasm_alloc")(4);
    assert.ok(ctxOutPtr !== 0);

    try {
        assert.equal(fn("quentra_ctx_create")(3, keyPtr, 32, ctxOutPtr), 0);
        const ctx = new DataView(getMemBuffer(memory)).getUint32(ctxOutPtr, true);

        const webAad = encodeCanonicalWebAad("https://app.quentra.example", "/api/v1/vault", "user-42", 1765000000000, reqNonce);
        const wrongOriginAad = encodeCanonicalWebAad("https://evil.example", "/api/v1/vault", "user-42", 1765000000000, reqNonce);
        const msg = new TextEncoder().encode("Quentra-WebClient-Origin-Protected-Payload");
        const cap = Number(fn("quentra_packet_required_size")(BigInt(msg.byteLength)));

        const aadPtr = allocAndCopy(fn, memory, webAad);
        const badAadPtr = allocAndCopy(fn, memory, wrongOriginAad);
        const msgPtr = allocAndCopy(fn, memory, msg);
        const pktPtr = fn("quentra_wasm_alloc")(cap);
        const pktLenPtr = fn("quentra_wasm_alloc")(4);
        const outPtr = fn("quentra_wasm_alloc")(msg.byteLength);
        const outLenPtr = fn("quentra_wasm_alloc")(4);

        try {
            assert.equal(
                fn("quentra_wasm_seal_with_entropy")(ctx, entPtr, aadPtr, webAad.byteLength, msgPtr, msg.byteLength, pktPtr, cap, pktLenPtr),
                0
            );
            const written = new DataView(getMemBuffer(memory)).getUint32(pktLenPtr, true);

            assert.equal(
                fn("quentra_ctx_open")(ctx, pktPtr, written, aadPtr, webAad.byteLength, outPtr, msg.byteLength, outLenPtr),
                0
            );
            const decLen = new DataView(getMemBuffer(memory)).getUint32(outLenPtr, true);
            const recovered = new Uint8Array(getMemBuffer(memory), outPtr, decLen).slice();
            assert.deepEqual(recovered, msg);
            recovered.fill(0);

            new Uint8Array(getMemBuffer(memory), outPtr, msg.byteLength).fill(0xAA);
            assert.equal(
                fn("quentra_ctx_open")(ctx, pktPtr, written, badAadPtr, wrongOriginAad.byteLength, outPtr, msg.byteLength, outLenPtr),
                -9
            );
            const canarySlice = new Uint8Array(getMemBuffer(memory), outPtr, msg.byteLength);
            for (const b of canarySlice) {
                assert.equal(b, 0xAA);
            }
        } finally {
            webAad.fill(0);
            wrongOriginAad.fill(0);
            fn("quentra_wasm_free")(aadPtr, webAad.byteLength);
            fn("quentra_wasm_free")(badAadPtr, wrongOriginAad.byteLength);
            fn("quentra_wasm_free")(msgPtr, msg.byteLength);
            fn("quentra_wasm_free")(pktPtr, cap);
            fn("quentra_wasm_free")(pktLenPtr, 4);
            fn("quentra_wasm_free")(outPtr, msg.byteLength);
            fn("quentra_wasm_free")(outLenPtr, 4);
        }

        const streamEnt = new Uint8Array(56);
        globalThis.crypto.getRandomValues(streamEnt);
        const sEntPtr = allocAndCopy(fn, memory, streamEnt);
        const sEncPtrOut = fn("quentra_wasm_alloc")(4);
        const sDecPtrOut = fn("quentra_wasm_alloc")(4);
        const sSaltPtr = allocAndCopy(fn, memory, streamEnt.subarray(0, 32));
        const sNoncePtr = allocAndCopy(fn, memory, streamEnt.subarray(32, 56));
        streamEnt.fill(0);

        const c1 = new Uint8Array(65536).fill(0x31);
        const c2 = new Uint8Array(131072).fill(0x52);
        const c1Ptr = allocAndCopy(fn, memory, c1);
        const c2Ptr = allocAndCopy(fn, memory, c2);
        const p1Cap = Number(fn("quentra_packet_required_size")(BigInt(c1.byteLength)));
        const p2Cap = Number(fn("quentra_packet_required_size")(BigInt(c2.byteLength)));
        const p1Ptr = fn("quentra_wasm_alloc")(p1Cap);
        const p2Ptr = fn("quentra_wasm_alloc")(p2Cap);
        const out1Ptr = fn("quentra_wasm_alloc")(c1.byteLength);
        const out2Ptr = fn("quentra_wasm_alloc")(c2.byteLength);
        const l1Ptr = fn("quentra_wasm_alloc")(4);
        const l2Ptr = fn("quentra_wasm_alloc")(4);
        const finPtr = fn("quentra_wasm_alloc")(4);
        const epPtr = fn("quentra_wasm_alloc")(8);

        try {
            assert.equal(fn("quentra_wasm_stream_create_with_entropy")(ctx, sEntPtr, 1n, sEncPtrOut), 0);
            assert.equal(fn("quentra_stream_create")(ctx, sSaltPtr, sNoncePtr, 1n, 0, sDecPtrOut), 0);

            const view = new DataView(getMemBuffer(memory));
            const sEnc = view.getUint32(sEncPtrOut, true);
            const sDec = view.getUint32(sDecPtrOut, true);

            try {
                assert.equal(fn("quentra_stream_push_chunk")(sEnc, 0, 0, c1Ptr, c1.byteLength, 0, p1Ptr, p1Cap, l1Ptr), 0);
                assert.equal(fn("quentra_stream_push_chunk")(sEnc, 0, 0, c2Ptr, c2.byteLength, 1, p2Ptr, p2Cap, l2Ptr), 0);
                assert.equal(fn("quentra_stream_finish")(sEnc), 0);

                const p1Len = new DataView(getMemBuffer(memory)).getUint32(l1Ptr, true);
                const p2Len = new DataView(getMemBuffer(memory)).getUint32(l2Ptr, true);

                assert.equal(fn("quentra_stream_pull_chunk")(sDec, p1Ptr, p1Len, 0, 0, out1Ptr, c1.byteLength, l1Ptr, finPtr), 0);
                assert.equal(new DataView(getMemBuffer(memory)).getInt32(finPtr, true), 0);
                assert.equal(fn("quentra_stream_pull_chunk")(sDec, p2Ptr, p2Len, 0, 0, out2Ptr, c2.byteLength, l2Ptr, finPtr), 0);
                assert.equal(new DataView(getMemBuffer(memory)).getInt32(finPtr, true), 1);
                assert.equal(fn("quentra_stream_finish")(sDec), 0);
                assert.equal(fn("quentra_stream_epoch")(sDec, epPtr), 0);
                assert.equal(new DataView(getMemBuffer(memory)).getBigUint64(epPtr, true), 1n);
            } finally {
                fn("quentra_stream_destroy")(sEnc);
                fn("quentra_stream_destroy")(sDec);
            }
        } finally {
            c1.fill(0);
            c2.fill(0);
            fn("quentra_wasm_free")(sEntPtr, 56);
            fn("quentra_wasm_free")(sEncPtrOut, 4);
            fn("quentra_wasm_free")(sDecPtrOut, 4);
            fn("quentra_wasm_free")(sSaltPtr, 32);
            fn("quentra_wasm_free")(sNoncePtr, 24);
            fn("quentra_wasm_free")(c1Ptr, c1.byteLength);
            fn("quentra_wasm_free")(c2Ptr, c2.byteLength);
            fn("quentra_wasm_free")(p1Ptr, p1Cap);
            fn("quentra_wasm_free")(p2Ptr, p2Cap);
            fn("quentra_wasm_free")(out1Ptr, c1.byteLength);
            fn("quentra_wasm_free")(out2Ptr, c2.byteLength);
            fn("quentra_wasm_free")(l1Ptr, 4);
            fn("quentra_wasm_free")(l2Ptr, 4);
            fn("quentra_wasm_free")(finPtr, 4);
            fn("quentra_wasm_free")(epPtr, 8);
            fn("quentra_ctx_destroy")(ctx);
        }
    } finally {
        key.fill(0);
        entropy.fill(0);
        reqNonce.fill(0);
        fn("quentra_wasm_free")(keyPtr, 32);
        fn("quentra_wasm_free")(entPtr, 56);
        fn("quentra_wasm_free")(ctxOutPtr, 4);
    }

    const wasmBytes = await readFile(new URL("../build/quentra.wasm", import.meta.url));
    assert.ok(wasmBytes.byteLength > 0);
    console.log("wasm_integration_test=PASS");
}

runWasmIntegration();
