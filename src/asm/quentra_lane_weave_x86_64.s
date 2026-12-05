.intel_syntax noprefix
.text

.macro GF2_ADD dst, src, tmp
    mov \tmp, \dst
    or \dst, \src
    and \tmp, \src
    sub \dst, \tmp
.endm

.macro WEAVE_PAIR a, b, m
    mov rax, \b
    shl rax, 1
    or rax, 1
    add \a, \m
    imul \a, rax
    mov rax, \a
    rol rax, 23
    GF2_ADD \b, rax, rdx
    mov rax, \b
    and rax, \m
    mov rcx, \b
    not rcx
    and rcx, \a
    add rax, rcx
    ror rax, 13
    GF2_ADD \a, rax, rdx
    mov rax, \a
    ror rax, 37
    add \b, rax
.endm

.macro UNWEAVE_R dst, add_off, mul_off, rot_off, rot_imm
    add \dst, [rsi + \add_off]
    mov rax, [rsi + \mul_off]
    shl rax, 1
    or rax, 1
    imul \dst, rax
    mov rax, [rsi + \rot_off]
    ror rax, \rot_imm
    GF2_ADD \dst, rax, rdx
.endm

.macro UNWEAVE_L dst, add_off, mul_off, rot_off, rot_imm
    add \dst, [rsi + \add_off]
    mov rax, [rsi + \mul_off]
    shl rax, 1
    or rax, 1
    imul \dst, rax
    mov rax, [rsi + \rot_off]
    rol rax, \rot_imm
    GF2_ADD \dst, rax, rdx
.endm

.globl quentra_lane_weave_round
.type quentra_lane_weave_round, @function
quentra_lane_weave_round:
    test rdi, rdi
    jz .Lweave_ret

    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15

    movabs rax, 0x6A09E667F3BCC909
    mov rbx, rsi
    imul rbx, rax
    add rbx, rdx

    movabs rax, 0x9E3779B97F4A7C15
    mov rbp, rdx
    imul rbp, rax
    mov rax, rsi
    ror rax, 17
    add rbp, rax

    mov r8,  [rdi]
    mov r9,  [rdi + 8]
    mov r10, [rdi + 16]
    mov r11, [rdi + 24]
    mov r12, [rdi + 32]
    mov r13, [rdi + 40]
    mov r14, [rdi + 48]
    mov r15, [rdi + 56]

    WEAVE_PAIR r8,  r9,  rbx
    WEAVE_PAIR r10, r11, rbp

    mov rsi, rbx
    GF2_ADD rsi, rbp, rdx
    WEAVE_PAIR r12, r13, rsi

    mov rsi, rbx
    add rsi, rbp
    WEAVE_PAIR r14, r15, rsi

    mov rax, r11
    ror rax, 11
    GF2_ADD r8, rax, rdx

    mov rax, r13
    rol rax, 19
    add r10, rax

    mov rax, r15
    ror rax, 29
    GF2_ADD r12, rax, rdx

    mov rax, r9
    rol rax, 31
    add r14, rax

    mov rax, r12
    ror rax, 7
    GF2_ADD r9, rax, rdx

    mov rax, r14
    rol rax, 17
    add r11, rax

    mov rax, r8
    ror rax, 41
    GF2_ADD r13, rax, rdx

    mov rax, r10
    rol rax, 53
    add r15, rax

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

    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx

.Lweave_ret:
    ret
.size quentra_lane_weave_round, .-quentra_lane_weave_round

.globl quentra_lane_unweave_fold
.type quentra_lane_unweave_fold, @function
quentra_lane_unweave_fold:
    test rdi, rdi
    jz .Lunweave_ret
    test rsi, rsi
    jz .Lunweave_ret

    push r12
    push r13
    push r14
    push r15

    mov r8,  [rdi]
    mov r9,  [rdi + 8]
    mov r10, [rdi + 16]
    mov r11, [rdi + 24]
    mov r12, [rdi + 32]
    mov r13, [rdi + 40]
    mov r14, [rdi + 48]
    mov r15, [rdi + 56]

    UNWEAVE_R r8,  24, 40, 0,  17
    UNWEAVE_L r9,  32, 48, 8,  23
    UNWEAVE_R r10, 40, 56, 16, 29
    UNWEAVE_L r11, 48, 0,  24, 31
    UNWEAVE_R r12, 56, 8,  32, 37
    UNWEAVE_L r13, 0,  16, 40, 41
    UNWEAVE_R r14, 8,  24, 48, 43
    UNWEAVE_L r15, 16, 32, 56, 47

    mov [rdi],      r8
    mov [rdi + 8],  r9
    mov [rdi + 16], r10
    mov [rdi + 24], r11
    mov [rdi + 32], r12
    mov [rdi + 40], r13
    mov [rdi + 48], r14
    mov [rdi + 56], r15

    mov eax, 0
    mov edx, 0
    mov r8d, 0
    mov r9d, 0
    mov r10d, 0
    mov r11d, 0

    pop r15
    pop r14
    pop r13
    pop r12

.Lunweave_ret:
    ret
.size quentra_lane_unweave_fold, .-quentra_lane_unweave_fold

.section .note.GNU-stack,"",@progbits
