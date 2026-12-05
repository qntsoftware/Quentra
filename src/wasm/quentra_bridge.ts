export const QUENTRA_HEADER_LEN = 72;
export const QUENTRA_TAG_LEN = 32;
export const QUENTRA_MIN_PACKET_LEN = QUENTRA_HEADER_LEN + QUENTRA_TAG_LEN;
export const QUENTRA_MASTER_KEY_LEN = 32;
export const QUENTRA_SALT_LEN = 32;
export const QUENTRA_NONCE_LEN = 24;
export const QUENTRA_ENTROPY_LEN = 56;

export const enum QuentraProfile {
    HybridExperimental = 0x01,
    PqStandard = 0x02,
    WasmLight = 0x03
}

export interface QuentraWasmExports {
    memory: WebAssembly.Memory;
    quentra_wasm_alloc(size: number): number;
    quentra_wasm_free(ptr: number, size: number): void;
    quentra_packet_required_size(ciphertextLen: bigint): number;
    quentra_ctx_create(
        profile: number,
        masterKeyPtr: number,
        masterKeyLen: number,
        outCtxPtr: number
    ): number;
    quentra_wasm_seal_with_entropy(
        ctx: number,
        entropyPtr: number,
        aadPtr: number,
        aadLen: number,
        plaintextPtr: number,
        plaintextLen: number,
        outPacketPtr: number,
        outPacketCap: number,
        outPacketLenPtr: number
    ): number;
    quentra_ctx_open(
        ctx: number,
        packetPtr: number,
        packetLen: number,
        aadPtr: number,
        aadLen: number,
        outPlaintextPtr: number,
        outPlaintextCap: number,
        outPlaintextLenPtr: number
    ): number;
    quentra_ctx_destroy(ctx: number): void;
    quentra_stream_create(
        ctx: number,
        saltPtr: number,
        baseNoncePtr: number,
        epochInterval: bigint,
        isEncrypt: number,
        outStreamPtr: number
    ): number;
    quentra_wasm_stream_create_with_entropy(
        ctx: number,
        entropyPtr: number,
        epochInterval: bigint,
        outStreamPtr: number
    ): number;
    quentra_stream_push_chunk(
        stream: number,
        aadPtr: number,
        aadLen: number,
        plaintextPtr: number,
        plaintextLen: number,
        isFinal: number,
        outPacketPtr: number,
        outPacketCap: number,
        outPacketLenPtr: number
    ): number;
    quentra_stream_pull_chunk(
        stream: number,
        packetPtr: number,
        packetLen: number,
        aadPtr: number,
        aadLen: number,
        outPlaintextPtr: number,
        outPlaintextCap: number,
        outPlaintextLenPtr: number,
        outIsFinalPtr: number
    ): number;
    quentra_stream_finish(stream: number): number;
    quentra_stream_epoch(stream: number, outEpochPtr: number): number;
    quentra_stream_destroy(stream: number): void;
}

export class QuentraError extends Error {
    public readonly code: number;

    constructor(code: number, message: string) {
        super(`${message} (code=${code})`);
        this.code = code;
    }
}

function requireCsprng(): Crypto {
    const c = globalThis.crypto;
    if (!c || typeof c.getRandomValues !== "function") {
        throw new QuentraError(-12, "CSPRNG unavailable in host environment");
    }
    return c;
}

function allocChecked(wasm: QuentraWasmExports, size: number): number {
    const ptr = wasm.quentra_wasm_alloc(size);
    if (ptr === 0) {
        throw new QuentraError(-8, "Wasm linear memory allocation failed");
    }
    return ptr;
}

function allocAndCopy(wasm: QuentraWasmExports, src: Uint8Array): number {
    const ptr = allocChecked(wasm, src.byteLength);
    const mem = new Uint8Array(wasm.memory.buffer);
    if (ptr + src.byteLength > mem.byteLength) {
        wasm.quentra_wasm_free(ptr, src.byteLength);
        throw new QuentraError(-8, "Wasm linear memory boundary violation");
    }
    mem.set(src, ptr);
    return ptr;
}

export interface PullChunkResult {
    plaintext: Uint8Array;
    isFinal: boolean;
}

export class QuentraWasmStream {
    private readonly wasm: QuentraWasmExports;
    private streamPtr: number;

    constructor(wasm: QuentraWasmExports, streamPtr: number) {
        this.wasm = wasm;
        this.streamPtr = streamPtr;
    }

    public pushChunk(
        plaintext: Uint8Array,
        isFinal: boolean,
        aad: Uint8Array = new Uint8Array(0)
    ): Uint8Array {
        this.ensureActive();

        const packetCap = this.wasm.quentra_packet_required_size(BigInt(plaintext.byteLength));
        if (packetCap === 0) {
            throw new QuentraError(-8, "Chunk exceeds maximum allowed packet size");
        }

        const aadPtr = aad.byteLength > 0 ? allocAndCopy(this.wasm, aad) : 0;
        const ptPtr = plaintext.byteLength > 0 ? allocAndCopy(this.wasm, plaintext) : 0;
        const outPtr = allocChecked(this.wasm, packetCap);
        const outLenPtr = allocChecked(this.wasm, 4);

        try {
            const status = this.wasm.quentra_stream_push_chunk(
                this.streamPtr,
                aadPtr,
                aad.byteLength,
                ptPtr,
                plaintext.byteLength,
                isFinal ? 1 : 0,
                outPtr,
                packetCap,
                outLenPtr
            );
            if (status !== 0) {
                throw new QuentraError(status, "Stream push chunk failed");
            }
            const written = new DataView(this.wasm.memory.buffer).getUint32(outLenPtr, true);
            if (written > packetCap) {
                throw new QuentraError(-8, "Output chunk length out of bounds");
            }
            return new Uint8Array(this.wasm.memory.buffer, outPtr, written).slice();
        } finally {
            if (aadPtr !== 0) {
                this.wasm.quentra_wasm_free(aadPtr, aad.byteLength);
            }
            if (ptPtr !== 0) {
                this.wasm.quentra_wasm_free(ptPtr, plaintext.byteLength);
            }
            this.wasm.quentra_wasm_free(outPtr, packetCap);
            this.wasm.quentra_wasm_free(outLenPtr, 4);
        }
    }

    public pullChunk(
        packet: Uint8Array,
        aad: Uint8Array = new Uint8Array(0)
    ): PullChunkResult {
        this.ensureActive();

        if (packet.byteLength < QUENTRA_MIN_PACKET_LEN) {
            throw new QuentraError(-7, "Chunk smaller than minimum Quentra container size");
        }

        const ptCap = packet.byteLength - QUENTRA_MIN_PACKET_LEN;
        const pktPtr = allocAndCopy(this.wasm, packet);
        const aadPtr = aad.byteLength > 0 ? allocAndCopy(this.wasm, aad) : 0;
        const outPtPtr = ptCap > 0 ? allocChecked(this.wasm, ptCap) : 0;
        const outPtLenPtr = allocChecked(this.wasm, 4);
        const outFinalPtr = allocChecked(this.wasm, 4);

        try {
            const status = this.wasm.quentra_stream_pull_chunk(
                this.streamPtr,
                pktPtr,
                packet.byteLength,
                aadPtr,
                aad.byteLength,
                outPtPtr,
                ptCap,
                outPtLenPtr,
                outFinalPtr
            );
            if (status !== 0) {
                throw new QuentraError(status, "Stream pull chunk authentication failed");
            }
            const view = new DataView(this.wasm.memory.buffer);
            const written = view.getUint32(outPtLenPtr, true);
            const isFinal = view.getInt32(outFinalPtr, true) !== 0;
            if (written > ptCap) {
                throw new QuentraError(-8, "Decoded chunk length out of bounds");
            }
            const plaintext = written > 0
                ? new Uint8Array(this.wasm.memory.buffer, outPtPtr, written).slice()
                : new Uint8Array(0);
            return { plaintext, isFinal };
        } finally {
            this.wasm.quentra_wasm_free(pktPtr, packet.byteLength);
            if (aadPtr !== 0) {
                this.wasm.quentra_wasm_free(aadPtr, aad.byteLength);
            }
            if (outPtPtr !== 0) {
                this.wasm.quentra_wasm_free(outPtPtr, ptCap);
            }
            this.wasm.quentra_wasm_free(outPtLenPtr, 4);
            this.wasm.quentra_wasm_free(outFinalPtr, 4);
        }
    }

    public finish(): void {
        this.ensureActive();
        const status = this.wasm.quentra_stream_finish(this.streamPtr);
        if (status !== 0) {
            throw new QuentraError(status, "Stream truncated before final chunk");
        }
    }

    public epoch(): bigint {
        this.ensureActive();
        const outEpochPtr = allocChecked(this.wasm, 8);
        try {
            const status = this.wasm.quentra_stream_epoch(this.streamPtr, outEpochPtr);
            if (status !== 0) {
                throw new QuentraError(status, "Failed to query stream epoch");
            }
            return new DataView(this.wasm.memory.buffer).getBigUint64(outEpochPtr, true);
        } finally {
            this.wasm.quentra_wasm_free(outEpochPtr, 8);
        }
    }

    public destroy(): void {
        if (this.streamPtr !== 0) {
            this.wasm.quentra_stream_destroy(this.streamPtr);
            this.streamPtr = 0;
        }
    }

    private ensureActive(): void {
        if (this.streamPtr === 0) {
            throw new QuentraError(-11, "Quentra stream is destroyed");
        }
    }
}

export class QuentraWasmBridge {
    private readonly wasm: QuentraWasmExports;
    private ctxPtr = 0;

    constructor(wasm: QuentraWasmExports, masterKey: Uint8Array, profile: QuentraProfile = QuentraProfile.WasmLight) {
        if (masterKey.byteLength !== QUENTRA_MASTER_KEY_LEN) {
            throw new QuentraError(-1, "Master key must be 32 bytes");
        }
        this.wasm = wasm;

        const keyPtr = allocAndCopy(this.wasm, masterKey);
        const outCtxPtr = allocChecked(this.wasm, 4);
        try {
            const status = this.wasm.quentra_ctx_create(profile, keyPtr, QUENTRA_MASTER_KEY_LEN, outCtxPtr);
            if (status !== 0) {
                throw new QuentraError(status, "Context initialization failed");
            }
            this.ctxPtr = new DataView(this.wasm.memory.buffer).getUint32(outCtxPtr, true);
        } finally {
            this.wasm.quentra_wasm_free(keyPtr, QUENTRA_MASTER_KEY_LEN);
            this.wasm.quentra_wasm_free(outCtxPtr, 4);
        }
    }

    public seal(plaintext: Uint8Array, aad: Uint8Array = new Uint8Array(0)): Uint8Array {
        this.ensureActive();

        const entropy = new Uint8Array(QUENTRA_ENTROPY_LEN);
        requireCsprng().getRandomValues(entropy);

        const packetCap = this.wasm.quentra_packet_required_size(BigInt(plaintext.byteLength));
        if (packetCap === 0) {
            throw new QuentraError(-8, "Plaintext exceeds maximum allowed packet size");
        }

        const entropyPtr = allocAndCopy(this.wasm, entropy);
        entropy.fill(0);

        const aadPtr = aad.byteLength > 0 ? allocAndCopy(this.wasm, aad) : 0;
        const ptPtr = plaintext.byteLength > 0 ? allocAndCopy(this.wasm, plaintext) : 0;
        const outPtr = allocChecked(this.wasm, packetCap);
        const outLenPtr = allocChecked(this.wasm, 4);

        try {
            const status = this.wasm.quentra_wasm_seal_with_entropy(
                this.ctxPtr,
                entropyPtr,
                aadPtr,
                aad.byteLength,
                ptPtr,
                plaintext.byteLength,
                outPtr,
                packetCap,
                outLenPtr
            );
            if (status !== 0) {
                throw new QuentraError(status, "Seal operation failed");
            }
            const written = new DataView(this.wasm.memory.buffer).getUint32(outLenPtr, true);
            if (written > packetCap) {
                throw new QuentraError(-8, "Output packet length out of bounds");
            }
            return new Uint8Array(this.wasm.memory.buffer, outPtr, written).slice();
        } finally {
            this.wasm.quentra_wasm_free(entropyPtr, QUENTRA_ENTROPY_LEN);
            if (aadPtr !== 0) {
                this.wasm.quentra_wasm_free(aadPtr, aad.byteLength);
            }
            if (ptPtr !== 0) {
                this.wasm.quentra_wasm_free(ptPtr, plaintext.byteLength);
            }
            this.wasm.quentra_wasm_free(outPtr, packetCap);
            this.wasm.quentra_wasm_free(outLenPtr, 4);
        }
    }

    public open(packet: Uint8Array, aad: Uint8Array = new Uint8Array(0)): Uint8Array {
        this.ensureActive();

        if (packet.byteLength < QUENTRA_MIN_PACKET_LEN) {
            throw new QuentraError(-7, "Packet smaller than minimum Quentra container size");
        }

        const ptCap = packet.byteLength - QUENTRA_MIN_PACKET_LEN;
        const pktPtr = allocAndCopy(this.wasm, packet);
        const aadPtr = aad.byteLength > 0 ? allocAndCopy(this.wasm, aad) : 0;
        const outPtPtr = ptCap > 0 ? allocChecked(this.wasm, ptCap) : 0;
        const outPtLenPtr = allocChecked(this.wasm, 4);

        try {
            const status = this.wasm.quentra_ctx_open(
                this.ctxPtr,
                pktPtr,
                packet.byteLength,
                aadPtr,
                aad.byteLength,
                outPtPtr,
                ptCap,
                outPtLenPtr
            );
            if (status !== 0) {
                throw new QuentraError(status, "Open or authentication failed");
            }
            const written = new DataView(this.wasm.memory.buffer).getUint32(outPtLenPtr, true);
            if (written > ptCap) {
                throw new QuentraError(-8, "Decoded plaintext length out of bounds");
            }
            return written > 0
                ? new Uint8Array(this.wasm.memory.buffer, outPtPtr, written).slice()
                : new Uint8Array(0);
        } finally {
            this.wasm.quentra_wasm_free(pktPtr, packet.byteLength);
            if (aadPtr !== 0) {
                this.wasm.quentra_wasm_free(aadPtr, aad.byteLength);
            }
            if (outPtPtr !== 0) {
                this.wasm.quentra_wasm_free(outPtPtr, ptCap);
            }
            this.wasm.quentra_wasm_free(outPtLenPtr, 4);
        }
    }

    public createEncryptStream(epochInterval: bigint = 64n): { stream: QuentraWasmStream; headerEntropy: Uint8Array } {
        this.ensureActive();

        const entropy = new Uint8Array(QUENTRA_ENTROPY_LEN);
        requireCsprng().getRandomValues(entropy);
        const publicHeaderEntropy = entropy.slice();

        const entropyPtr = allocAndCopy(this.wasm, entropy);
        entropy.fill(0);
        const outStreamPtr = allocChecked(this.wasm, 4);

        try {
            const status = this.wasm.quentra_wasm_stream_create_with_entropy(
                this.ctxPtr,
                entropyPtr,
                epochInterval,
                outStreamPtr
            );
            if (status !== 0) {
                throw new QuentraError(status, "Encrypt stream creation failed");
            }
            const streamPtr = new DataView(this.wasm.memory.buffer).getUint32(outStreamPtr, true);
            return {
                stream: new QuentraWasmStream(this.wasm, streamPtr),
                headerEntropy: publicHeaderEntropy
            };
        } finally {
            this.wasm.quentra_wasm_free(entropyPtr, QUENTRA_ENTROPY_LEN);
            this.wasm.quentra_wasm_free(outStreamPtr, 4);
        }
    }

    public createDecryptStream(
        salt: Uint8Array,
        baseNonce: Uint8Array,
        epochInterval: bigint = 64n
    ): QuentraWasmStream {
        this.ensureActive();
        if (salt.byteLength !== QUENTRA_SALT_LEN || baseNonce.byteLength !== QUENTRA_NONCE_LEN) {
            throw new QuentraError(-1, "Invalid salt or base nonce length");
        }

        const saltPtr = allocAndCopy(this.wasm, salt);
        const noncePtr = allocAndCopy(this.wasm, baseNonce);
        const outStreamPtr = allocChecked(this.wasm, 4);

        try {
            const status = this.wasm.quentra_stream_create(
                this.ctxPtr,
                saltPtr,
                noncePtr,
                epochInterval,
                0,
                outStreamPtr
            );
            if (status !== 0) {
                throw new QuentraError(status, "Decrypt stream creation failed");
            }
            const streamPtr = new DataView(this.wasm.memory.buffer).getUint32(outStreamPtr, true);
            return new QuentraWasmStream(this.wasm, streamPtr);
        } finally {
            this.wasm.quentra_wasm_free(saltPtr, QUENTRA_SALT_LEN);
            this.wasm.quentra_wasm_free(noncePtr, QUENTRA_NONCE_LEN);
            this.wasm.quentra_wasm_free(outStreamPtr, 4);
        }
    }

    public destroy(): void {
        if (this.ctxPtr !== 0) {
            this.wasm.quentra_ctx_destroy(this.ctxPtr);
            this.ctxPtr = 0;
        }
    }

    private ensureActive(): void {
        if (this.ctxPtr === 0) {
            throw new QuentraError(-11, "Quentra context is destroyed");
        }
    }
}
