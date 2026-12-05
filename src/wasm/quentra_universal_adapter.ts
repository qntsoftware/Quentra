import {
    QuentraError,
    QuentraProfile,
    QuentraWasmBridge,
    QuentraWasmExports
} from "./quentra_bridge";
import { QuentraStreamSession, SealedStreamBundle } from "./quentra_stream_bridge";

export const enum QuentraTarget {
    Desktop = 0x01,
    Server = 0x02,
    Mobile = 0x03,
    WebWasm = 0x04,
    PasswordVault = 0x05,
    AppState = 0x06
}

export const enum QuentraDefenseLevel {
    Normal = 0,
    Elevated = 1,
    Rotate = 2,
    Locked = 3
}

export interface UniversalTargetSpec {
    profile: QuentraProfile;
    chunkSize: number;
    epochInterval: bigint;
    orbitalTtlMs: number;
    lockThreshold: number;
}

export function getTargetSpec(target: QuentraTarget): UniversalTargetSpec {
    switch (target) {
        case QuentraTarget.Desktop:
            return { profile: QuentraProfile.HybridExperimental, chunkSize: 65536, epochInterval: 64n, orbitalTtlMs: 1000, lockThreshold: 100 };
        case QuentraTarget.Server:
            return { profile: QuentraProfile.PqStandard, chunkSize: 262144, epochInterval: 128n, orbitalTtlMs: 1000, lockThreshold: 120 };
        case QuentraTarget.Mobile:
            return { profile: QuentraProfile.WasmLight, chunkSize: 32768, epochInterval: 32n, orbitalTtlMs: 1000, lockThreshold: 90 };
        case QuentraTarget.WebWasm:
            return { profile: QuentraProfile.WasmLight, chunkSize: 16384, epochInterval: 32n, orbitalTtlMs: 1000, lockThreshold: 90 };
        case QuentraTarget.PasswordVault:
            return { profile: QuentraProfile.PqStandard, chunkSize: 4096, epochInterval: 16n, orbitalTtlMs: 1000, lockThreshold: 100 };
        case QuentraTarget.AppState:
        default:
            return { profile: QuentraProfile.HybridExperimental, chunkSize: 16384, epochInterval: 32n, orbitalTtlMs: 1000, lockThreshold: 100 };
    }
}

export class QuentraUniversalAdapter {
    private readonly bridge: QuentraWasmBridge;
    private readonly streamSession: QuentraStreamSession;
    private readonly spec: UniversalTargetSpec;
    private transientKey: Uint8Array | null = null;
    private transientExpiresMs = 0;
    private defenseScore = 0;
    private defenseLevel: QuentraDefenseLevel = QuentraDefenseLevel.Normal;

    constructor(wasm: QuentraWasmExports, masterKey: Uint8Array, target: QuentraTarget = QuentraTarget.WebWasm) {
        this.spec = getTargetSpec(target);
        this.bridge = new QuentraWasmBridge(wasm, masterKey, this.spec.profile);
        this.streamSession = new QuentraStreamSession(this.bridge, this.spec.chunkSize, this.spec.epochInterval);
    }

    public armTransientOrbitalKey(keyBytes: Uint8Array, nowMs: number = Date.now()): void {
        if (this.defenseLevel === QuentraDefenseLevel.Locked) {
            throw new QuentraError(-17, "Adapter locked by defense engine");
        }
        this.wipeTransientKey();
        this.transientKey = keyBytes.slice();
        this.transientExpiresMs = nowMs + this.spec.orbitalTtlMs;
    }

    public consumeTransientOrbitalKey(nowMs: number = Date.now()): Uint8Array {
        if (this.transientKey === null || nowMs > this.transientExpiresMs) {
            this.wipeTransientKey();
            this.recordOutcome(-16);
            throw new QuentraError(-16, "1-second orbital key expired and wiped");
        }
        const out = this.transientKey.slice();
        this.wipeTransientKey();
        return out;
    }

    public sealRecord(plaintext: Uint8Array, domainAad: Uint8Array): Uint8Array {
        this.ensureUnlocked();
        try {
            const pkt = this.bridge.seal(plaintext, domainAad);
            this.recordOutcome(0);
            return pkt;
        } catch (err) {
            const code = err instanceof QuentraError ? err.code : -99;
            this.recordOutcome(code);
            throw err;
        }
    }

    public openRecord(packet: Uint8Array, domainAad: Uint8Array): Uint8Array {
        this.ensureUnlocked();
        try {
            const pt = this.bridge.open(packet, domainAad);
            this.recordOutcome(0);
            return pt;
        } catch (err) {
            const code = err instanceof QuentraError ? err.code : -9;
            this.recordOutcome(code);
            throw err;
        }
    }

    public sealStream(plaintext: Uint8Array, domainAad: Uint8Array): SealedStreamBundle {
        this.ensureUnlocked();
        return this.streamSession.sealBuffer(plaintext, domainAad);
    }

    public openStream(bundle: SealedStreamBundle, domainAad: Uint8Array): Uint8Array {
        this.ensureUnlocked();
        try {
            const pt = this.streamSession.openBundle(bundle, domainAad);
            this.recordOutcome(0);
            return pt;
        } catch (err) {
            const code = err instanceof QuentraError ? err.code : -9;
            this.recordOutcome(code);
            throw err;
        }
    }

    public currentDefenseLevel(): QuentraDefenseLevel {
        return this.defenseLevel;
    }

    public destroy(): void {
        this.wipeTransientKey();
        this.bridge.destroy();
    }

    private wipeTransientKey(): void {
        if (this.transientKey !== null) {
            this.transientKey.fill(0);
            this.transientKey = null;
        }
        this.transientExpiresMs = 0;
    }

    private ensureUnlocked(): void {
        if (this.defenseLevel === QuentraDefenseLevel.Locked) {
            throw new QuentraError(-17, "Session locked by self-defense agent");
        }
    }

    private recordOutcome(statusCode: number): void {
        if (statusCode === 0) {
            this.defenseScore = Math.max(0, this.defenseScore - 10);
        } else if (statusCode === -9) {
            this.defenseScore += 35;
        } else if (statusCode === -14 || statusCode === -15) {
            this.defenseScore += 30;
        } else if (statusCode === -16) {
            this.defenseScore += 25;
        } else {
            this.defenseScore += 20;
        }

        if (this.defenseScore >= this.spec.lockThreshold) {
            this.defenseLevel = QuentraDefenseLevel.Locked;
            this.destroy();
        } else if (this.defenseScore >= Math.floor((this.spec.lockThreshold * 70) / 100)) {
            this.defenseLevel = QuentraDefenseLevel.Rotate;
        } else if (this.defenseScore >= Math.floor((this.spec.lockThreshold * 30) / 100)) {
            this.defenseLevel = QuentraDefenseLevel.Elevated;
        } else {
            this.defenseLevel = QuentraDefenseLevel.Normal;
        }
    }
}
