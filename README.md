# Quentra

[![Quentra CI](https://github.com/qntsoftware/Quentra/actions/workflows/ci.yml/badge.svg)](https://github.com/qntsoftware/Quentra/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/qntsoftware/Quentra?include_prereleases&color=00b894&label=release)](https://github.com/qntsoftware/Quentra/releases/tag/v1.0.0)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

![C11](https://img.shields.io/badge/C-11-00599C?style=flat&logo=c&logoColor=white)
![C++20](https://img.shields.io/badge/C%2B%2B-20-00599C?style=flat&logo=cplusplus&logoColor=white)
![x86_64 Assembly](https://img.shields.io/badge/Assembly-x86__64-654FF0?style=flat&logo=assemblyscript&logoColor=white)
![WebAssembly](https://img.shields.io/badge/WebAssembly-Wasm%20%2F%20TS-654FF0?style=flat&logo=webassembly&logoColor=white)
![Cryptography](https://img.shields.io/badge/Domain-Cryptography%20%26%20E2EE-111111?style=flat&logo=letsencrypt&logoColor=00e5ff)
![Zero-XOR](https://img.shields.io/badge/Direct%20XOR-0%20Ops-d63031?style=flat)
![Tests](https://img.shields.io/badge/Tests-19%2F19%20PASS-2ecc71?style=flat)

**Quentra** is a modular, multi-language cryptographic architecture designed for post-quantum security margins, high-diffusion algebraic mixing, strict memory hygiene, and cross-platform determinism across **C11**, **C++20**, **x86_64 Assembly**, and **WebAssembly (Wasm / TypeScript)**.

---

## 1. Project Overview & Design Philosophy

Quentra avoids a single monolithic implementation by enforcing clean responsibilities behind a stable `extern "C"` ABI boundary (`include/quentra_abi.h`):

- **Zero Direct `XOR` (`^` / `xor`) Rule:** Every bitwise $\mathrm{GF}(2)$ addition across C, C++, Assembly, TypeScript, and tests is realized without `^` or `xor` via the borrow-free algebraic identity $\mathrm{gf2\_add}(a, b) = (a \mid b) - (a \mathbin{\&} b)$, paired with modular byte stream operations over $\mathbb{Z}/256\mathbb{Z}$.
- **Zero-Comment Source Code:** All source and header files contain `0` comments so no inline hints leak internal transformation intent; documentation lives strictly in `README.md`.
- **Verify-Before-Decrypt:** Integrity authentication (`quentra_tag_chain_verify` + `quentra_ct_memcmp`) always executes before a single byte of plaintext is written to the caller's output buffer.
- **Multi-Domain & Multi-OS Support:** Universal profiles for Desktop (`Windows`, `Linux`, `macOS`), Server, Mobile (`Android`), Browser/Edge (`WebAssembly`), Password Vaults, App State, and bidirectional End-to-End Encrypted (`E2EE`) sessions.

---

## 2. Systematic Architecture & Flow Diagrams

### Layer & Module Dependency Graph

```mermaid
flowchart TD
    WEB["Web Client & Universal Adapter<br/>(quentra_web_client.ts, quentra_universal_adapter.ts)"] --> WASM_BR["Wasm Bridge & Stream Session<br/>(quentra_bridge.ts, quentra_stream_bridge.ts, quentra_wasm.c)"]
    MESH["Unified Coupled P2P Mesh<br/>(quentra_unified_mesh.cpp/.hpp)"] --> E2EE["E2EE Session (A &lt;-&gt; B)<br/>(quentra_e2ee_session.cpp/.hpp)"]
    MESH --> ORB["1000ms Orbital Key<br/>(quentra_orbital_key.c)"]
    MESH --> DEF["Self-Defense Micro-Engine<br/>(quentra_defense_agent.cpp/.hpp)"]
    E2EE --> ORB
    E2EE --> DEF
    VAULT["Universal OS & Vault Profiles<br/>(quentra_vault_profiles.c)"] --> KEYGEN["CSPRNG & Secret KDF<br/>(quentra_keygen.c)"]
    VAULT --> ORB
    VAULT --> DEF
    ORB --> ENG["C++20 State Machine & StreamEngine<br/>(quentra_engine.cpp/.hpp)"]
    WASM_BR --> ENG
    ENG --> BINDER["Domain Binder & Epoch Ratchet<br/>(quentra_domain_binder.cpp/.hpp)"]
    ENG --> TAG["Auth Tag Chain & Verify-Before-Decrypt<br/>(quentra_tag_chain.c)"]
    ENG --> ENV["QTR1 Envelope & Secure Zero<br/>(quentra_envelope.c)"]
    BINDER --> WEAVE["Cross-Lane Weave<br/>(quentra_lane_weave_ref.c / .s)"]
    BINDER --> CORE["Dual-Ring Q-CRF Core<br/>(quentra_core_ref.c / .s)"]
    TAG --> WEAVE
    TAG --> CORE
    TAG --> ENV
```

### Core Protocol Flows

#### A. Seal & Verify-Before-Decrypt Open
```text
Seal:
  [Nonce Reuse Check] -> [DomainBinder: enc_key, mac_key] -> [Apply Keystream (+ mod 256)]
      -> [QTR1 Header Encode] -> [TagChain Absorb(Header | StreamCtx | AAD | CT)] -> [32B Tag]

Open (Verify-Before-Decrypt):
  [QTR1 Decode] -> [Flags/Profile/Salt Check] -> [DomainBinder: enc_key, mac_key]
      -> [TagChain Verify (quentra_ct_memcmp)]
      ├── Mismatch ──► [QUENTRA_ERR_AUTH_FAILED (-9)] (out_plaintext untouched)
      └── Match    ──► [Apply Keystream (- mod 256)] -> [QUENTRA_OK (0)]
```

#### B. Chunked Stream + Epoch Ratchet
```text
Chunk k:
  chunk_nonce = derive(base_nonce, chunk_index = k, epoch)
  stream_ctx  = [epoch (8B) | chunk_index (8B) | is_final (1B) | 0...]
  Seal/Open chunk k with stream_ctx bound into TagChain
  If (!is_final && (chunk_index % epoch_interval == 0)):
      [quentra_domain_bind_epoch] -> derive (next_enc, next_mac)
      -> [quentra_secure_zero(old_enc, old_mac)] -> epoch += 1
```

#### C. E2EE (`A <-> B`) & `1000 ms` Orbital Key + Defense Lock
```text
Endpoint A (local=A, peer=B)            Endpoint B (local=B, peer=A)
  send_master = KDF(secret, A->B)         recv_master = KDF(secret, A->B)
  recv_master = KDF(secret, B->A)         send_master = KDF(secret, B->A)
  wire = [seq(8B) | ts(8B) | QTR1]  ───►  1. Defense Lock Check
                                          2. Replay Check (seq == recv_seq)
                                          3. Clock Skew Check (|ts - now| <= max_skew)
                                          4. 1000ms Orbital Transient Key Unmask & Open
                                          5. Defense Score Update (+35 AUTH / -10 OK)
                                          6. Zeroize & Direction Ratchet on threshold
```

---

## 3. Mathematical Formulas & Calculation Steps

### 3.1. Carry-Free $\mathrm{GF}(2)$ Addition & Byte Stream
For any $a, b \in \lbrace 0, 1 \rbrace^{64}$, since $(a_i \lor b_i) \ge (a_i \land b_i)$ at every bit position $i$, subtraction propagates zero borrows:

$$
\mathrm{gf2\_add}(a, b) = (a \mid b) - (a \mathbin{\&} b)
$$

Bytewise encryption and decryption operate over $\mathbb{Z}/256\mathbb{Z}$:

$$
c_i = (p_i + k_i) \bmod 256, \qquad p_i = (c_i - k_i) \bmod 256
$$

### 3.2. $\mathrm{GF}(2^{64})$ Field Arithmetic (`0x1B`)
Using the irreducible polynomial $P(x) = x^{64} + x^4 + x^3 + x + 1$ (reduction constant $\mathrm{0x1B}$):

$$
\mathrm{gf2\_xtime}(a) = \mathrm{gf2\_add}\big(a \ll 1,\; (0 - (a \gg 63)) \mathbin{\&} \mathrm{0x1B}\big)
$$

$$
\mathrm{gf2\_poly\_mix}(a) = \mathrm{gf2\_add}\big(\mathrm{gf2\_add}(a, \mathrm{gf2\_xtime}(a)),\; \mathrm{gf2\_xtime}^4(a)\big) \equiv a \cdot (x^4 + x + 1) \pmod{P(x)}
$$

### 3.3. Dual-Ring Q-CRF Permutation & Constants
- **Irrational Fractional Constants:**
  - Silver Ratio ($\delta_S - 2 = \sqrt{2}-1$): $L_{-1} = \mathrm{0x6A09E667F3BCC908}$, odd multiplier $\mathrm{0x6A09E667F3BCC909}$
  - Golden Ratio ($\phi - 1$): $L_0 = \mathrm{0x9E3779B97F4A7C15}$
  - $\sqrt{3} - 1$: $C_{\sqrt{3}} = \mathrm{0xBB67AE8584CAA73B}$ (odd), $\pi - 3$: $C_\pi = \mathrm{0x243F6A8885A308D3}$, $e - 2$: $C_e = \mathrm{0xB7E151628AED2A6B}$
- **Lucas-Like Round Recurrence:**

$$
L_r = (L_{r-1} + L_{r-2} + C_\pi) \cdot C_{\sqrt{3}} \pmod{2^{64}}
$$

- **Bijective Odd Multiplication & Cubic Cross-Word Step (`qcrf_step`):**

$$
m = d \cdot ((s \ll 1) \mid 1) \pmod{2^{64}}, \qquad v_f = \mathrm{gf2\_poly\_mix}\big(\mathrm{gf2\_add}(d,\; \mathrm{gf2\_add}(m, \mathrm{rotr64}(m, 32)))\big)
$$

$$
\mathrm{cubic}(s, c_1, c_2) = (s \mathbin{\&} c_1 \mathbin{\&} c_2) + (\neg s \mathbin{\&} c_1) \pmod{2^{64}}
$$

$$
v_m = \mathrm{gf2\_add}\big(v_f,\; \mathrm{rotr64}(\mathrm{cubic}, 19)\big), \qquad d' = \mathrm{gf2\_add}\Big(v_m,\; \mathrm{gf2\_add}\big(s \mathbin{\&} M_r,\; \mathrm{rotr64}(v_m \mathbin{\&} \neg M_r,\; \sigma_r)\big)\Big) + L_r
$$

  where $\sigma_r = (L_r \gg 58) \mid 1 \in \lbrace 1..63 \rbrace$ and $M_r = \mathrm{gf2\_add}(L_r, K_3)$.

### 3.4. Diffusion (`quentra_asm_diffuse_mix`) & Cross-Lane Weave
`quentra_asm_diffuse_mix` initializes each lane $i \in \lbrace 0..7 \rbrace$ with prime rotations $p = (13, 19, 29, 31, 37, 41, 47, 53)$:

$$
s_i = \mathrm{gf2\_add}\Big((d_i + C_\phi) \cdot ((s_{\mathrm{src},i} \ll 1) \mid 1),\; \mathrm{rotr64}(s_{\mathrm{src},(i+3)\bmod 8},\; p_i)\Big)
$$

followed by two full `ARX_G` column/diagonal waves wrapping `gf2_poly_mix` on all 8 lanes. `quentra_lane_weave_round` mixes lane pairs with prime angles `(11, 19, 29, 31, 7, 17, 41, 53)`, and `quentra_lane_unweave_fold` folds peer lanes using `(17, 23, 29, 31, 37, 41, 43, 47)`.

### 3.5. Orbital Transient Key (`1000 ms` TTL) & E2EE Direction Derivation
From the 512-bit orbital state $S[0..7]$ derived over `(platform_tag, os_class, target, domain_id, window_step, salt, nonce, base_key)`:

$$
P = 4 + (S_0 \bmod 5) \in \lbrace 4..8 \rbrace, \qquad L_{\mathrm{repr}} = 48 + (S_1 \bmod 49) \in \lbrace 48..96 \rbrace
$$

$$
O_i = \mathrm{gf2\_poly\_mix}\big(S_i + (i+1) C_\phi\big), \qquad \Phi_i = \mathrm{gf2\_add}\Big(\mathrm{rotr64}(O_i, (11i+7)\bmod 64) \cdot ((T_{\mathrm{plat}} \ll 1) \mid 1),\; S_{(i+3)\bmod 8}\Big)
$$

$$
K_{\mathrm{transient}}[j] = \mathrm{gf2\_add\_u8}\big(K_{\mathrm{base}}[j],\; \mathrm{ram\_mask}[j]\big), \qquad t_{\mathrm{exp}} = t_{\mathrm{created}} + \mathrm{ttl\_ms}\; (1000\mathrm{ ms default})
$$

If `now_ms < created_ms` or `now_ms > expires_ms`, `quentra_orbital_resolve` immediately wipes `quentra_orbital_key_t` with `quentra_secure_zero` and returns `QUENTRA_ERR_ORBITAL_EXPIRED`.

For E2EE sessions between endpoints $A$ and $B$:

$$
K_{A \to B} = \mathrm{KDF}\big(S_{\mathrm{shared}}, \mathrm{salt}, \mathrm{"QTR\text{-}E2EE\text{-}DIR"} \parallel \mathrm{sid} \parallel A \parallel B\big)
$$

$$
K_{B \to A} = \mathrm{KDF}\big(S_{\mathrm{shared}}, \mathrm{salt}, \mathrm{"QTR\text{-}E2EE\text{-}DIR"} \parallel \mathrm{sid} \parallel B \parallel A\big)
$$

### 3.6. 2026 Wide-Width Unified Coupled Defense-Cipher Mesh (`quentra_unified_mesh`)
Instead of a single monolithic 1 GB block (which causes L1/L2/L3 cache thrashing, unbounded latency, and late integrity verification), Quentra's 2026 wide-mesh uses a **1024-bit (`16 x uint64_t`) coupled state** $M_{\mathrm{dir}}[0..15]$ paired with **512-bit (`64 byte`) extended directional key material** $K_{\mathrm{wide}}[0..63]$ and **`64 KB`–`1 MB` bounded streaming windows** (`QUENTRA_WIDE_CHUNK_64K` .. `QUENTRA_WIDE_CHUNK_1M`) for 1 GB+ data streams.

The 1024-bit state splits into $L = M_{\mathrm{dir}}[0..7]$ and $H = M_{\mathrm{dir}}[8..15]$ and couples via dual-state cross-folding over the 512-bit core primitives:

$$
L' = \mathrm{Permute}_{12}\Big(\mathrm{Diffuse}\big(\mathrm{Weave}(L, \mathrm{seq}, t_{\mathrm{msg}}),\; H\big),\; \mathrm{rk}_{\mathrm{lo}}\Big)
$$

$$
H' = \mathrm{Permute}_{12}\Big(\mathrm{Diffuse}\big(\mathrm{Unweave}(H, L'),\; \mathrm{rk}_{\mathrm{hi}}\big),\; \mathrm{rk}_{\mathrm{hi}}\Big)
$$

Before sealing or opening a P2P E2EE message or `64 KB`–`1 MB` stream chunk, the full 512-bit folded prefix $(M_{\mathrm{dir}}[0..3] \parallel M_{\mathrm{dir}}[8..11])$ is bound into the authenticated `AAD`:

$$
\mathrm{AAD}_{\mathrm{coupled}} = \big(M_{\mathrm{dir}}[0..3] \parallel M_{\mathrm{dir}}[8..11]\big) \parallel \mathrm{AAD}_{\mathrm{user}}
$$

Meanwhile, `run_local_orbital_guard` dynamically perturbs the local device orbital phase with `defense_phase = (lvl * SILVER_ODD) + score`. Upon reaching `defense_lock_threshold`, `wipe_and_lock()` zeroizes `wide_send_mesh_[16]`, `wide_recv_mesh_[16]`, `wide_send_key_[64]`, `wide_recv_key_[64]`, `orb_guard_seed_`, `salt_`, and destroys all `e2ee_` / `stream_` handles (`QUENTRA_ERR_DEFENSE_LOCKED`).

---

## 4. `QTR1` Container Layout & Status Codes

| Offset | Size | Field |
| :--- | :--- | :--- |
| `0x00..0x03` | 4 B | Magic (`51 54 52 31` / `QTR1`) |
| `0x04` | 1 B | Version (`0x01`) |
| `0x05` | 1 B | Profile (`0x01` Hybrid, `0x02` PQ Standard, `0x03` Wasm Light) |
| `0x06..0x07` | 2 B | Flags (`0x0001` Has AAD, `0x0002` Stream Chunk, `0x0004` Stream Final) |
| `0x08..0x27` | 32 B | Salt |
| `0x28..0x3F` | 24 B | Nonce |
| `0x40..0x47` | 8 B | Ciphertext Length (Big-Endian `uint64_t`) |
| `0x48..0x48+N-1` | N B | Ciphertext |
| `0x48+N..0x67+N` | 32 B | Auth Tag |

| Status Code | Name | Meaning |
| :--- | :--- | :--- |
| `0` | `QUENTRA_OK` | Success |
| `-1` .. `-8` | `QUENTRA_ERR_INVALID_ARG` .. `OVERFLOW` | Invalid argument, buffer size, magic/version/profile/flags, truncation, overflow |
| `-9` | `QUENTRA_ERR_AUTH_FAILED` | Tag mismatch (`Verify-Before-Decrypt` rejected) |
| `-10` | `QUENTRA_ERR_NONCE_REUSE` | Nonce reuse detected under active context |
| `-11` / `-12` | `QUENTRA_ERR_STATE_INVALID` / `RNG_FAILED` | Invalid lifecycle state / CSPRNG failure |
| `-13` .. `-15` | `QUENTRA_ERR_STREAM_*` | Stream finalized, sequence/replay error, or truncated stream |
| `-16` | `QUENTRA_ERR_ORBITAL_EXPIRED` | `1000 ms` orbital key TTL expired or clock skew exceeded |
| `-17` | `QUENTRA_ERR_DEFENSE_LOCKED` | Adaptive self-defense agent locked session |

---

## 5. Integration Examples

### Website / Browser Client (`src/wasm/quentra_web_client.ts`)
```ts
import { QuentraWebClient } from "./src/wasm/quentra_web_client";

const client = new QuentraWebClient(wasmExports, sessionKeyBytes);
const envelope = client.sealJson(
    { action: "transfer", amount: 250 },
    { origin: window.location.origin, endpointPath: "/api/v1/tx", userId: "user-42" }
);
const verified = client.openJson<{ action: string; amount: number }>(
    envelope,
    { origin: window.location.origin, endpointPath: "/api/v1/tx", userId: "user-42" }
);
client.destroy();
```

### E2EE Bidirectional Session (`src/cpp/quentra_e2ee_session.cpp`)
```c
quentra_e2ee_t *alice = NULL, *bob = NULL;
quentra_e2ee_create(QUENTRA_PROFILE_PQ_STANDARD, shared_secret, 32, salt, 7001ULL, 101ULL, 202ULL, 64ULL, 30000ULL, &alice);
quentra_e2ee_create(QUENTRA_PROFILE_PQ_STANDARD, shared_secret, 32, salt, 7001ULL, 202ULL, 101ULL, 64ULL, 30000ULL, &bob);
quentra_e2ee_seal(alice, aad, aad_len, now_ms, pt, pt_len, wire, sizeof(wire), &wire_len);
quentra_e2ee_open(bob, wire, wire_len, aad, aad_len, now_ms, bob_defense, out_pt, sizeof(out_pt), &out_len);
```

---

## 6. Build & Verification Commands

### Windows (MSVC `/O2 /W4`)
```powershell
mkdir build
cl /nologo /O2 /W4 /Iinclude /std:c11 /Fo:build\ /c src\c\quentra_envelope.c src\c\quentra_lane_weave_ref.c src\c\quentra_tag_chain.c src\c\quentra_keygen.c src\c\quentra_orbital_key.c src\c\quentra_vault_profiles.c src\c\quentra_audit_helpers.c src\asm\quentra_core_ref.c src\wasm\quentra_wasm.c
cl /nologo /O2 /W4 /EHsc /Iinclude /std:c++20 /Fo:build\ /c src\cpp\quentra_domain_binder.cpp src\cpp\quentra_defense_agent.cpp src\cpp\quentra_e2ee_session.cpp src\cpp\quentra_unified_mesh.cpp src\cpp\quentra_engine.cpp tests\quentra_test_suite.cpp
link /nologo /OUT:build\quentra_test.exe build\*.obj
.\build\quentra_test.exe
```

### Linux (`GCC` + `x86_64` Assembly) & WebAssembly (`emcc` + Node.js)
```bash
bash scripts/build_linux.sh
bash scripts/build_wasm.sh
```

---

## 7. Measured Test & Benchmark Results (Windows x64, MSVC `/O2 /W4`, `v1.0.0`)

- **All 19 Test & Benchmark Suites (`quentra_test.exe`):** `19/19 PASS` (`0` compiler warnings, `clangd` `0` errors)
- **Q-CRF 1-bit input flip:** `258 / 512` bits (`50.39%`)
- **AEAD 1-bit nonce flip:** `258 / 512` bits (`50.39%`)
- **Diffuse Mix 64-trial mean 1-bit flip:** `255.44 / 512` bits (`49.89%`)
- **Lane Weave 1-bit salt flip:** `261 / 512` bits (`50.98%`)
- **Deterministic KAT Tag Prefix:** `F0A4EA18`, `perm[0] = 20A36B155F1C43EC`
- **E2EE Checks:** reflection `QUENTRA_ERR_AUTH_FAILED (-9)`, clock skew `QUENTRA_ERR_ORBITAL_EXPIRED (-16)`, replay `QUENTRA_ERR_STREAM_SEQUENCE (-14)`, direction epochs `(A: 1/0, B: 0/1)`
- **Unified Mesh P2P & 1 MB Stream Window Checks:** `1024-bit` state + `512-bit` key; Windows Peer A `(planets=6, len=52)` <-> Android Peer B `(planets=7, len=59)` interoperable with `(A: 1/0, B: 0/1)`; `256 KB` + `1 MB` stream chunks verified (`oversize = QUENTRA_ERR_OVERFLOW (-8)`); forged flood locks and wipes keys (`wiped_ep=(0,0)`, `QUENTRA_ERR_DEFENSE_LOCKED (-17)`)
- **Resilience & Audit Helpers (`src/c/quentra_audit_helpers.c`):** `quentra_audit_ct_memcmp_matrix`, `quentra_audit_zeroize_roundtrip`, `quentra_audit_orbital_ttl_bounds` (`t = 10000..11000 ms` valid, `9999 ms` & `11001 ms` wiped), multi-P2P session isolation (`cross = -9`, `s1_lock = 3`, `s2_lvl = 1`), and clean re-initialization (`reinit = 1`)
- **1 MB Chunked Stream (64 KB chunks, full bytewise verification):** `enc = 16.42 MB/s`, `dec = 16.55 MB/s`
- **16 MB Chunked Stream (64 KB chunks, full bytewise verification):** `enc = 14.16 MB/s`, `dec = 15.46 MB/s`

---

## 8. Security & Cryptographic Audit Notice

Quentra is an experimental, research-grade multi-layer cryptographic architecture. **It has not yet undergone an independent third-party cryptographic audit.** Do not deploy Quentra in regulated or mission-critical production environments without independent formal review and cryptanalysis.

---

## License

MIT License. See [LICENSE](LICENSE).
