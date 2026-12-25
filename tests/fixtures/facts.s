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
1:  xor eax, eax
    pop rbx
    ret
    .size main, .-main
    .section .note.GNU-stack,"",@progbits
