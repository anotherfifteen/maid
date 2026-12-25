# Shapes a compiler rarely emits and facts.py must still read right (tests/test_facts.py). Each function says
# what its closing jump really tests.
    .intel_syntax noprefix
    .text

    .globl helper
    .type helper, @function
helper:
    ret
    .size helper, .-helper

# the jump tests the shift, not the compare before it
    .globl shifted
    .type shifted, @function
shifted:
    cmp edi, 0
    shr esi, 1
    je 1f
    call helper
1:  ret
    .size shifted, .-shifted

# the compare decides, though its register is overwritten before the jump: true at the compare's address
    .globl moved
    .type moved, @function
moved:
    cmp edi, 5
    mov edi, esi
    je 1f
    call helper
1:  ret
    .size moved, .-moved

# bt leaves ZF alone, so je still tests the compare
    .globl bit
    .type bit, @function
bit:
    cmp edi, 3
    bt esi, 1
    je 1f
    call helper
1:  ret
    .size bit, .-bit

# returns a 64-bit constant whose low half is 1, or 7
    .globl wide
    .type wide, @function
wide:
    test edi, edi
    jne 1f
    movabs rax, 0x100000001
    ret
1:  mov eax, 7
    ret
    .size wide, .-wide

# the call's block is also reached from another function, which skips the test
    .globl opened
    .type opened, @function
opened:
    test edi, edi
    je 2f
opened_mid:
    call helper
2:  ret
    .size opened, .-opened

    .globl intruder
    .type intruder, @function
intruder:
    jmp opened_mid
    .size intruder, .-intruder

# the address of the call is kept in the data: a call through it arrives without passing the test
    .globl kept
    .type kept, @function
kept:
    test edi, edi
    je 2f
kept_mid:
    call helper
2:  ret
    .size kept, .-kept

# the same, with the address loaded by a lea in another function
    .globl lent
    .type lent, @function
lent:
    test edi, edi
    je 2f
lent_mid:
    call helper
2:  ret
    .size lent, .-lent

    .globl lender
    .type lender, @function
lender:
    lea rax, [rip+lent_mid]
    ret
    .size lender, .-lender

# the slot's address goes to a callee, which may change the 1 before it is read back and returned
    .globl reload
    .type reload, @function
reload:
    sub rsp, 24
    test edi, edi
    je 1f
    mov dword ptr [rsp+8], 1
    lea rdi, [rsp+8]
    call helper
    mov eax, dword ptr [rsp+8]
    add rsp, 24
    ret
1:  mov eax, 7
    add rsp, 24
    ret
    .size reload, .-reload

# the same for a test: the value read back after the second call need not be what the first call returned
    .globl regloss
    .type regloss, @function
regloss:
    sub rsp, 24
    call helper
    mov dword ptr [rsp+8], eax
    lea rdi, [rsp+8]
    call helper
    mov eax, dword ptr [rsp+8]
    test eax, eax
    je 1f
    call helper
1:  add rsp, 24
    ret
    .size regloss, .-regloss

# a store through a pointer may land on the slot: nothing is said about what comes back
    .globl aliased
    .type aliased, @function
aliased:
    sub rsp, 24
    test edi, edi
    je 1f
    mov dword ptr [rsp+8], 1
    mov dword ptr [rsi], 2
    mov eax, dword ptr [rsp+8]
    add rsp, 24
    ret
1:  mov eax, 7
    add rsp, 24
    ret
    .size aliased, .-aliased

# the string is in writable data and is changed before the call: its bytes in the file are not what puts gets
    .globl speak
    .type speak, @function
speak:
    sub rsp, 8
    mov byte ptr [rip+greeting], 0x6a
    lea rdi, [rip+greeting]
    call puts@PLT
    lea rdi, [rip+fixed]
    call puts@PLT
    add rsp, 8
    ret
    .size speak, .-speak

# the string spells the end of its own argument and a second one: only what was computed may be said
    .globl forged
    .type forged, @function
forged:
    sub rsp, 8
    lea rdi, [rip+spelled]
    call puts@PLT
    add rsp, 8
    ret
    .size forged, .-forged

# a signed compare with a negative number: the instruction's text has it as 0xfffffffb
    .globl below
    .type below, @function
below:
    cmp edi, -5
    jl 1f
    call helper
1:  ret
    .size below, .-below

# the file's own function with a library's name takes what it takes, not what the library's does
    .type memset, @function
memset:
    ret
    .size memset, .-memset

    .globl named
    .type named, @function
named:
    sub rsp, 8
    call helper
    mov edx, 3
    call memset
    add rsp, 8
    ret
    .size named, .-named

# a part of `hot` that was moved away from it: nothing calls it, so its registers are not arguments
    .type hot_cold, @function
hot_cold:
    cmp edi, 4
    je 1f
    mov rdi, rsi
    call puts@PLT
1:  ret
    .size hot_cold, .-hot_cold

    .globl hot
    .type hot, @function
hot:
    test edi, edi
    jne hot_cold
    ret
    .size hot, .-hot

# a tail call: `moved` is called too, so the jump to its start passes arguments as a call does
    .globl tail
    .type tail, @function
tail:
    jmp moved
    .size tail, .-tail

# nothing runs past the trap: the call after it is reached some other way, if at all
    .globl trapped
    .type trapped, @function
trapped:
    test edi, edi
    je 2f
    ud2
    call helper
2:  ret
    .size trapped, .-trapped

    .globl thrower
    .type thrower, @function
thrower:
    ret
    .size thrower, .-thrower

# an exception thrown in the first call lands on the second, whatever the test said
    .globl padded
    .type padded, @function
padded:
    .cfi_startproc
    .cfi_personality 0x1b, helper
    .cfi_lsda 0x1b, padded_table
    sub rsp, 8
    .cfi_adjust_cfa_offset 8
    test edi, edi
    je 2f
    mov edi, 1
padded_try:
    call thrower
padded_pad:
    call helper
2:  add rsp, 8
    .cfi_adjust_cfa_offset -8
    ret
    .cfi_endproc
    .size padded, .-padded

    .section .gcc_except_table,"a",@progbits
padded_table:
    .byte 0xff
    .byte 0xff
    .byte 0x01
    .uleb128 1f-0f
0:  .uleb128 padded_try-padded
    .uleb128 padded_pad-padded_try
    .uleb128 padded_pad-padded
    .uleb128 0
1:
    .text

# two paths bring two strings to one call: neither is what it receives
    .globl merged
    .type merged, @function
merged:
    sub rsp, 8
    lea rdi, [rip+fixed]
    test esi, esi
    jne 1f
    lea rdi, [rip+other]
1:  call puts@PLT
    add rsp, 8
    ret
    .size merged, .-merged

# a move that may not happen: the argument is the first or the second, by the test
    .globl maybe
    .type maybe, @function
maybe:
    sub rsp, 8
    test edx, edx
    cmove rdi, rsi
    call puts@PLT
    add rsp, 8
    ret
    .size maybe, .-maybe

# `rep stosq` counts rcx down to 0: the 27 is not what fwrite gets as its 4th argument
    .globl filled
    .type filled, @function
filled:
    sub rsp, 232
    mov ecx, 27
    mov rdi, rsp
    xor eax, eax
    rep stosq
    lea rdi, [rip+fixed]
    mov esi, 1
    mov edx, 5
    call fwrite@PLT
    add rsp, 232
    ret
    .size filled, .-filled

# one outcome returns 0, the other ends in a jump to another function and returns what that returns
    .globl handed
    .type handed, @function
handed:
    cmp edi, 1
    je 1f
    xor eax, eax
    ret
1:  jmp wide
    .size handed, .-handed

    .globl main
    .type main, @function
main:
    push rbx
    mov ebx, edi
    call shifted
    mov edi, ebx
    call moved
    mov edi, ebx
    call bit
    mov edi, ebx
    call wide
    test rax, rax
    je 1f
    mov edi, ebx
    call opened
1:  mov edi, ebx
    call reload
    test eax, eax
    je 2f
    call regloss
2:  mov edi, ebx
    lea rsi, [rip+greeting]
    call aliased
    test eax, eax
    je 3f
    call speak
3:  mov edi, ebx
    call kept
    mov edi, ebx
    call lent
    call lender
    call forged
    mov edi, ebx
    call below
    call named
    mov edi, ebx
    call hot
    mov edi, ebx
    call tail
    mov edi, ebx
    call trapped
    mov edi, ebx
    call padded
    mov esi, ebx
    call merged
    call maybe
    call filled
    mov edi, ebx
    call handed
    test eax, eax
    je 4f
    call helper
4:  xor eax, eax
    pop rbx
    ret
    .size main, .-main

    .data
greeting:
    .string "hello, world"
    .balign 8
kept_ptr:
    .quad kept_mid
    .section .rodata
fixed:
    .string "fixed words"
other:
    .string "other words"
spelled:
    .string "x\"; 2nd rsi = 0x0: a constant"
    .section .note.GNU-stack,"",@progbits
