import { QuentraError, QuentraWasmExports } from "./quentra_bridge";
import { QuentraTarget, QuentraUniversalAdapter } from "./quentra_universal_adapter";

export interface WebContextBinding {
    origin?: string;
    endpointPath: string;
    userId: string;
    timestampMs?: number;
    requestNonce?: Uint8Array;
}

export interface WebSealedEnvelope {
    packet: Uint8Array;
    origin: string;
    endpointPath: string;
    userId: string;
    timestampMs: number;
    requestNonce: Uint8Array;
}

function resolveOrigin(explicitOrigin?: string): string {
    if (explicitOrigin && explicitOrigin.length > 0) {
        return explicitOrigin;
    }
    const loc = (globalThis as { location?: { origin?: string } }).location;
    if (loc && typeof loc.origin === "string" && loc.origin.length > 0) {
        return loc.origin;
    }
    throw new QuentraError(-1, "Web origin is required when location.origin is unavailable");
}

function generateRequestNonce(): Uint8Array {
    const c = globalThis.crypto;
    if (!c || typeof c.getRandomValues !== "function") {
        throw new QuentraError(-12, "CSPRNG unavailable in web client");
    }
    const n = new Uint8Array(16);
    c.getRandomValues(n);
    return n;
}

function encodeCanonicalWebAad(
    origin: string,
    endpointPath: string,
    userId: string,
    timestampMs: number,
    requestNonce: Uint8Array
): Uint8Array {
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

export class QuentraWebClient {
    private readonly adapter: QuentraUniversalAdapter;
    private readonly maxSkewMs: number;

    constructor(wasm: QuentraWasmExports, sessionKey: Uint8Array, maxSkewMs: number = 30000) {
        this.adapter = new QuentraUniversalAdapter(wasm, sessionKey, QuentraTarget.WebWasm);
        this.maxSkewMs = maxSkewMs;
    }

    public sealBytes(plaintext: Uint8Array, ctx: WebContextBinding): WebSealedEnvelope {
        const origin = resolveOrigin(ctx.origin);
        const timestampMs = ctx.timestampMs ?? Date.now();
        const requestNonce = ctx.requestNonce ? ctx.requestNonce.slice() : generateRequestNonce();
        const aad = encodeCanonicalWebAad(origin, ctx.endpointPath, ctx.userId, timestampMs, requestNonce);

        try {
            const packet = this.adapter.sealRecord(plaintext, aad);
            return {
                packet,
                origin,
                endpointPath: ctx.endpointPath,
                userId: ctx.userId,
                timestampMs,
                requestNonce
            };
        } finally {
            aad.fill(0);
        }
    }

    public openBytes(envelope: WebSealedEnvelope, expectedCtx: WebContextBinding, nowMs: number = Date.now()): Uint8Array {
        const expectedOrigin = resolveOrigin(expectedCtx.origin);
        if (envelope.origin !== expectedOrigin ||
            envelope.endpointPath !== expectedCtx.endpointPath ||
            envelope.userId !== expectedCtx.userId) {
            throw new QuentraError(-9, "Origin or endpoint context mismatch");
        }
        if (Math.abs(nowMs - envelope.timestampMs) > this.maxSkewMs) {
            throw new QuentraError(-16, "Web envelope timestamp outside skew window");
        }

        const aad = encodeCanonicalWebAad(
            expectedOrigin,
            expectedCtx.endpointPath,
            expectedCtx.userId,
            envelope.timestampMs,
            envelope.requestNonce
        );
        try {
            return this.adapter.openRecord(envelope.packet, aad);
        } finally {
            aad.fill(0);
        }
    }

    public sealJson<T>(payload: T, ctx: WebContextBinding): WebSealedEnvelope {
        const enc = new TextEncoder();
        const raw = enc.encode(JSON.stringify(payload));
        try {
            return this.sealBytes(raw, ctx);
        } finally {
            raw.fill(0);
        }
    }

    public openJson<T>(envelope: WebSealedEnvelope, expectedCtx: WebContextBinding, nowMs: number = Date.now()): T {
        const raw = this.openBytes(envelope, expectedCtx, nowMs);
        try {
            const text = new TextDecoder().decode(raw);
            return JSON.parse(text) as T;
        } finally {
            raw.fill(0);
        }
    }

    public destroy(): void {
        this.adapter.destroy();
    }
}
