.intel_syntax noprefix
.text

.macro GF2_ADD dst, src, tmp
    mov \tmp, \dst
    or \dst, \src
    and \tmp, \src
    sub \dst, \tmp
.endm

.macro GF2_XTIME reg, tmp1, tmp2
    mov \tmp1, \reg
    sar \tmp1, 63
    and \tmp1, 0x1B
    shl \reg, 1
    GF2_ADD \reg, \tmp1, \tmp2
.endm

.macro GF2_POLY_MIX reg, t1, t4, tmp1, tmp2
    mov \t1, \reg
    GF2_XTIME \t1, \tmp1, \tmp2
    mov \t4, \t1
    GF2_XTIME \t4, \tmp1, \tmp2
    GF2_XTIME \t4, \tmp1, \tmp2
    GF2_XTIME \t4, \tmp1, \tmp2
    GF2_ADD \reg, \t1, \tmp1
    GF2_ADD \reg, \t4, \tmp1
.endm

.macro ARX_G a, b, c, d
    add \a, \b
    GF2_ADD \d, \a, rax
    ror \d, 32
    add \c, \d
    GF2_ADD \b, \c, rax
    ror \b, 24
    add \a, \b
    GF2_ADD \d, \a, rax
    ror \d, 16
    add \c, \d
    GF2_ADD \b, \c, rax
    ror \b, 63
.endm

.macro NL_MIX dst, a, b
    mov rax, \a
    not rax
    and rax, \b
    GF2_ADD \dst, rax, rdx
.endm

.macro QCRF_STEP dst, src, c1, c2, key_slot
    mov rax, \src
    shl rax, 1
    or rax, 1
    imul rax, \dst
    mov rdx, rax
    ror rdx, 32
    GF2_ADD rax, rdx, rsi
    GF2_ADD \dst, rax, rsi
    mov rax, \dst
    mov [rsp + 32], rcx
    GF2_POLY_MIX rax, rdx, rcx, rbx, rsi
    mov rcx, [rsp + 32]
    mov \dst, rax
    mov rax, \src
    and rax, \c1
    and rax, \c2
    mov rdx, \src
    not rdx
    and rdx, \c1
    add rax, rdx
    ror rax, 19
    GF2_ADD \dst, rax, rsi
    mov rax, \src
    and rax, \key_slot
    mov rdx, \key_slot
    not rdx
    and rdx, \dst
    ror rdx, cl
    GF2_ADD rax, rdx, rsi
    GF2_ADD \dst, rax, rsi
    add \dst, [rsp + 16]
.endm

.globl quentra_asm_capabilities
.type quentra_asm_capabilities, @function
quentra_asm_capabilities:
    push rbx
    mov r8d, 0

    mov eax, 0
    cpuid
    mov r9d, eax

    cmp r9d, 1
    jb .Lcaps_done

    mov eax, 1
    mov ecx, 0
    cpuid
    bt ecx, 25
    jnc .Lcaps_check_avx2
    or r8d, 2

.Lcaps_check_avx2:
    cmp r9d, 7
    jb .Lcaps_done

    mov eax, 7
    mov ecx, 0
    cpuid
    bt ebx, 5
    jnc .Lcaps_done
    or r8d, 1

.Lcaps_done:
    mov eax, r8d
    pop rbx
    ret
.size quentra_asm_capabilities, .-quentra_asm_capabilities

.macro DIFF_MIX_LANE reg, dst_off, src_off, cross_off, rot_imm, c_reg
    mov \reg, [rdi + \dst_off]
    add \reg, \c_reg
    mov rax, [rsi + \src_off]
    shl rax, 1
    or rax, 1
    imul \reg, rax
    mov rax, [rsi + \cross_off]
    ror rax, \rot_imm
    GF2_ADD \reg, rax, rdx
.endm

.globl quentra_asm_diffuse_mix
.type quentra_asm_diffuse_mix, @function
quentra_asm_diffuse_mix:
    test rdi, rdi
    jz .Ldiff_ret
    test rsi, rsi
    jz .Ldiff_ret

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15

    movabs rbp, 0x9E3779B97F4A7C15

    DIFF_MIX_LANE r8,  0,  0,  24, 13, rbp
    DIFF_MIX_LANE r9,  8,  8,  32, 19, rbp
    DIFF_MIX_LANE r10, 16, 16, 40, 29, rbp
    DIFF_MIX_LANE r11, 24, 24, 48, 31, rbp
    DIFF_MIX_LANE r12, 32, 32, 56, 37, rbp
    DIFF_MIX_LANE r13, 40, 40, 0,  41, rbp
    DIFF_MIX_LANE r14, 48, 48, 8,  47, rbp
    DIFF_MIX_LANE r15, 56, 56, 16, 53, rbp

    ARX_G r8, r10, r12, r14
    ARX_G r9, r11, r13, r15
    ARX_G r8, r11, r12, r15
    ARX_G r9, r10, r13, r14

    GF2_POLY_MIX r8,  rax, rdx, rbx, rcx
    GF2_POLY_MIX r9,  rax, rdx, rbx, rcx
    GF2_POLY_MIX r10, rax, rdx, rbx, rcx
    GF2_POLY_MIX r11, rax, rdx, rbx, rcx
    GF2_POLY_MIX r12, rax, rdx, rbx, rcx
    GF2_POLY_MIX r13, rax, rdx, rbx, rcx
    GF2_POLY_MIX r14, rax, rdx, rbx, rcx
    GF2_POLY_MIX r15, rax, rdx, rbx, rcx

    ARX_G r8, r10, r12, r14
    ARX_G r9, r11, r13, r15
    ARX_G r8, r11, r12, r15
    ARX_G r9, r10, r13, r14

    mov [rdi],      r8
    mov [rdi + 8],  r9
    mov [rdi + 16], r10
    mov [rdi + 24], r11
    mov [rdi + 32], r12
    mov [rdi + 40], r13
    mov [rdi + 48], r14
    mov [rdi + 56], r15

    mov r8d, 0
    mov r9d, 0
    mov r10d, 0
    mov r11d, 0
    mov eax, 0
    mov edx, 0
    mov ecx, 0
    mov ebx, 0
    mov ebp, 0

    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx

.Ldiff_ret:
    ret
.size quentra_asm_diffuse_mix, .-quentra_asm_diffuse_mix

.globl quentra_asm_permute_block
.type quentra_asm_permute_block, @function
quentra_asm_permute_block:
    test rdi, rdi
    jz .Lperm_ret
    test rsi, rsi
    jz .Lperm_ret
    test edx, edx
    jz .Lperm_ret

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 56

    mov [rsp], edx
    movabs rax, 0x6A09E667F3BCC908
    mov [rsp + 48], rax
    movabs rbp, 0x9E3779B97F4A7C15

    mov r8,  [rdi]
    mov r9,  [rdi + 8]
    mov r10, [rdi + 16]
    mov r11, [rdi + 24]
    mov r12, [rdi + 32]
    mov r13, [rdi + 40]
    mov r14, [rdi + 48]
    mov r15, [rdi + 56]

    movabs rax, 0xBB67AE8584CAA73B
    GF2_ADD r8, rax, rdx
    add r9, [rsp + 48]
    movabs rax, 0x243F6A8885A308D3
    GF2_ADD r10, rax, rdx
    add r11, rbp
    movabs rax, 0xB7E151628AED2A6B
    GF2_ADD r12, rax, rdx

.Lperm_loop:
    movabs rax, 0x243F6A8885A308D3
    add rax, rbp
    add rax, [rsp + 48]
    movabs rdx, 0xBB67AE8584CAA73B
    imul rax, rdx
    mov [rsp + 48], rbp
    mov rbp, rax
    mov rbx, rax

    mov rax, [rsi]
    GF2_ADD rax, rbx, rdx
    GF2_ADD r8, rax, rdx
    add r9, [rsi + 8]
    mov rax, [rsi + 16]
    GF2_ADD r10, rax, rdx
    add r11, [rsi + 24]
    mov rax, rbx
    ror rax, 21
    mov rcx, [rsi + 32]
    GF2_ADD rax, rcx, rdx
    GF2_ADD r12, rax, rdx
    add r13, [rsi + 40]
    mov rax, [rsi + 48]
    GF2_ADD r14, rax, rdx
    add r15, [rsi + 56]

    ARX_G r8, r10, r12, r14
    ARX_G r9, r11, r13, r15

    mov rax, rbx
    mov rdx, [rsi + 24]
    GF2_ADD rax, rdx, rcx
    mov [rsp + 8], rax
    mov rax, rbx
    shr rax, 58
    or eax, 1
    mov ecx, eax
    mov [rsp + 16], rbx
    mov [rsp + 40], rsi

    QCRF_STEP r8,  r9,  r10, r11, [rsp + 8]
    QCRF_STEP r10, r11, r12, r13, [rsp + 8]
    QCRF_STEP r12, r13, r14, r15, [rsp + 8]
    QCRF_STEP r14, r15, r8,  r9,  [rsp + 8]

    mov rsi, [rsp + 40]

    NL_MIX r8,  r9,  r10
    NL_MIX r11, r12, r13
    NL_MIX r14, r15, r8
    NL_MIX r9,  r10, r11
    NL_MIX r12, r13, r14
    NL_MIX r15, r8,  r9
    NL_MIX r10, r11, r12
    NL_MIX r13, r14, r15

    ARX_G r8, r11, r12, r15
    ARX_G r9, r10, r13, r14

    dec dword ptr [rsp]
    jnz .Lperm_loop

    mov [rdi],      r8
    mov [rdi + 8],  r9
    mov [rdi + 16], r10
    mov [rdi + 24], r11
    mov [rdi + 32], r12
    mov [rdi + 40], r13
    mov [rdi + 48], r14
    mov [rdi + 56], r15

    mov eax, 0
    mov ecx, 0
    mov edx, 0
    mov ebx, 0
    mov ebp, 0
    mov r8d, 0
    mov r9d, 0
    mov r10d, 0
    mov r11d, 0
    mov qword ptr [rsp], 0
    mov qword ptr [rsp + 8], 0
    mov qword ptr [rsp + 16], 0
    mov qword ptr [rsp + 24], 0
    mov qword ptr [rsp + 32], 0
    mov qword ptr [rsp + 40], 0
    mov qword ptr [rsp + 48], 0

    add rsp, 56
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx

.Lperm_ret:
    ret
.size quentra_asm_permute_block, .-quentra_asm_permute_block

.section .note.GNU-stack,"",@progbits
