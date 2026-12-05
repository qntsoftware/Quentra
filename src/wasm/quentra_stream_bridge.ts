import {
    QUENTRA_NONCE_LEN,
    QUENTRA_SALT_LEN,
    QuentraError,
    QuentraWasmBridge,
    QuentraWasmStream
} from "./quentra_bridge";

export interface SealedStreamBundle {
    salt: Uint8Array;
    baseNonce: Uint8Array;
    epochInterval: bigint;
    chunks: Uint8Array[];
    finalEpoch: bigint;
}

export class QuentraStreamSession {
    private readonly bridge: QuentraWasmBridge;
    private readonly chunkSize: number;
    private readonly epochInterval: bigint;

    constructor(bridge: QuentraWasmBridge, chunkSize: number = 65536, epochInterval: bigint = 64n) {
        if (chunkSize <= 0) {
            throw new QuentraError(-1, "Chunk size must be positive");
        }
        if (epochInterval <= 0n) {
            throw new QuentraError(-1, "Epoch interval must be positive");
        }
        this.bridge = bridge;
        this.chunkSize = chunkSize;
        this.epochInterval = epochInterval;
    }

    public sealBuffer(plaintext: Uint8Array, aad: Uint8Array = new Uint8Array(0)): SealedStreamBundle {
        const { stream, headerEntropy } = this.bridge.createEncryptStream(this.epochInterval);
        const salt = headerEntropy.slice(0, QUENTRA_SALT_LEN);
        const baseNonce = headerEntropy.slice(QUENTRA_SALT_LEN, QUENTRA_SALT_LEN + QUENTRA_NONCE_LEN);
        headerEntropy.fill(0);

        const chunks: Uint8Array[] = [];
        try {
            if (plaintext.byteLength === 0) {
                chunks.push(stream.pushChunk(new Uint8Array(0), true, aad));
            } else {
                let offset = 0;
                while (offset < plaintext.byteLength) {
                    const end = Math.min(offset + this.chunkSize, plaintext.byteLength);
                    const isFinal = end === plaintext.byteLength;
                    const slice = plaintext.subarray(offset, end);
                    chunks.push(stream.pushChunk(slice, isFinal, aad));
                    offset = end;
                }
            }
            stream.finish();
            const finalEpoch = stream.epoch();
            return {
                salt,
                baseNonce,
                epochInterval: this.epochInterval,
                chunks,
                finalEpoch
            };
        } finally {
            stream.destroy();
        }
    }

    public openBundle(bundle: SealedStreamBundle, aad: Uint8Array = new Uint8Array(0)): Uint8Array {
        const stream: QuentraWasmStream = this.bridge.createDecryptStream(
            bundle.salt,
            bundle.baseNonce,
            bundle.epochInterval
        );

        const parts: Uint8Array[] = [];
        let totalLen = 0;
        let sawFinal = false;

        try {
            for (const pkt of bundle.chunks) {
                const res = stream.pullChunk(pkt, aad);
                parts.push(res.plaintext);
                totalLen += res.plaintext.byteLength;
                if (res.isFinal) {
                    sawFinal = true;
                }
            }
            stream.finish();
            if (!sawFinal) {
                throw new QuentraError(-15, "Missing final chunk marker");
            }
            const out = new Uint8Array(totalLen);
            let offset = 0;
            for (const p of parts) {
                out.set(p, offset);
                offset += p.byteLength;
                p.fill(0);
            }
            return out;
        } catch (err) {
            for (const p of parts) {
                p.fill(0);
            }
            throw err;
        } finally {
            stream.destroy();
        }
    }
}
