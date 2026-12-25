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
    xor eax, eax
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
    .section .note.GNU-stack,"",@progbits
