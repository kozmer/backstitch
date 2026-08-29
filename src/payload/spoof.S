#include "payload/spoof.h"

.section .spoof,"ax",@progbits
.p2align 4
.globl spoof_entry
.type spoof_entry,@function
spoof_entry:
    /*
     * this frame belongs to the anonymous payload. its saved rbp is the
     * genuine frame pointer of the file-backed caller and is the desync
     * anchor used by the second call.
     */
    pushq %rbp
    movq %rsp, %rbp

    movq %r12, SPOOF_CONFIG_SAVED_R12_OFFSET(%rdi)
    movq %rdi, %r12
    movq %rsp, SPOOF_CONFIG_SAVED_RSP_OFFSET(%r12)
    movq %rbp, SPOOF_CONFIG_SAVED_RBP_OFFSET(%r12)

    movl $SPOOF_PHASE_READY, SPOOF_CONFIG_PHASE_OFFSET(%r12)
    movl $0, SPOOF_CONFIG_STATUS_OFFSET(%r12)
    movq $0, SPOOF_CONFIG_DIRECT_RESULT_OFFSET(%r12)
    movq $0, SPOOF_CONFIG_TECHNIQUE_RESULT_OFFSET(%r12)

    /* baseline: an ordinary call retains anonymous payload frames. */
    movl $SPOOF_PHASE_DIRECT, SPOOF_CONFIG_PHASE_OFFSET(%r12)
    call .Ldirect_nanosleep
    movq %rax, SPOOF_CONFIG_DIRECT_RESULT_OFFSET(%r12)
    orl $SPOOF_STATUS_DIRECT_RETURNED, SPOOF_CONFIG_STATUS_OFFSET(%r12)

    /*
     * desync stack at target entry, where T is spoof_entry's rbp:
     *
     *   T-24  file-backed bridge (`ret`)
     *   T-16  anonymous private restoration address
     *   T-8   alignment padding
     *   T      genuine caller rbp
     *   T+8    return address in the file-backed caller
     *
     * control flow returns through the bridge and private restoration slot.
     * fp, dwarf and sframe recovery instead use the caller rbp and continue
     * through the pre-existing native tail at T/T+8.
     */
    movl $SPOOF_PHASE_TECHNIQUE, SPOOF_CONFIG_PHASE_OFFSET(%r12)
    cmpl $SPOOF_TECHNIQUE_DESYNC_VALUE, \
        SPOOF_CONFIG_TECHNIQUE_OFFSET(%r12)
    je .Lprepare_desync
    cmpl $SPOOF_TECHNIQUE_SYNTHETIC_VALUE, \
        SPOOF_CONFIG_TECHNIQUE_OFFSET(%r12)
    je .Lprepare_synthetic
    jmp .Lincomplete

.Lprepare_desync:
    subq $24, %rsp
    movq SPOOF_CONFIG_SAVED_RBP_OFFSET(%r12), %rbp
    jmp .Linstall_control

.Lprepare_synthetic:
    movq SPOOF_CONFIG_SYNTHETIC_RSP_OFFSET(%r12), %rsp
    movq SPOOF_CONFIG_SYNTHETIC_RBP_OFFSET(%r12), %rbp
    testq %rsp, %rsp
    jz .Lincomplete_restore_stack
    testq %rbp, %rbp
    jz .Lincomplete_restore_stack
    movq %rsp, %rax
    andq $15, %rax
    cmpq $8, %rax
    jne .Lincomplete_restore_stack
    testq $15, %rbp
    jnz .Lincomplete_restore_stack

.Linstall_control:
    movq SPOOF_CONFIG_BRIDGE_OFFSET(%r12), %rax
    movq %rax, 0(%rsp)
    leaq .Lrestore(%rip), %rax
    movq %rax, 8(%rsp)

    leaq .Ldelay(%rip), %rdi
    xorl %esi, %esi
    movq SPOOF_CONFIG_TARGET_OFFSET(%r12), %r11
    xorl %eax, %eax
    jmp *%r11

.Ldirect_nanosleep:
    /* the explicit frame exposes this anonymous caller to fp walking. */
    pushq %rbp
    movq %rsp, %rbp
    leaq .Ldelay(%rip), %rdi
    xorl %esi, %esi
    movq SPOOF_CONFIG_TARGET_OFFSET(%r12), %r11
    xorl %eax, %eax
    call *%r11
    leave
    ret

.Lrestore:
    movq %rax, SPOOF_CONFIG_TECHNIQUE_RESULT_OFFSET(%r12)
    orl $SPOOF_STATUS_TECHNIQUE_RESTORED, SPOOF_CONFIG_STATUS_OFFSET(%r12)
    movl $SPOOF_PHASE_COMPLETE, SPOOF_CONFIG_PHASE_OFFSET(%r12)

.Lreturn:
    movq SPOOF_CONFIG_SAVED_RSP_OFFSET(%r12), %rsp
    movq SPOOF_CONFIG_SAVED_RBP_OFFSET(%r12), %rbp
    movl SPOOF_CONFIG_STATUS_OFFSET(%r12), %eax
    movq SPOOF_CONFIG_SAVED_R12_OFFSET(%r12), %r12
    leave
    ret

.Lincomplete_restore_stack:
    movq SPOOF_CONFIG_SAVED_RSP_OFFSET(%r12), %rsp
    movq SPOOF_CONFIG_SAVED_RBP_OFFSET(%r12), %rbp
.Lincomplete:
    movq $-1, SPOOF_CONFIG_TECHNIQUE_RESULT_OFFSET(%r12)
    jmp .Lreturn

.p2align 3
.Ldelay:
    .quad 2
    .quad 0

.size spoof_entry, .-spoof_entry

.section .note.GNU-stack,"",@progbits
