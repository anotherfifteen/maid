/* Results that a contract (src/maid/contracts.py) gets wrong when an instruction's write goes unseen: each function
   stores 1, has another instruction change it, and returns what is there. tests/test_contracts.py calls them. */
#define ASM(name, body) __attribute__((naked, noinline)) int name(int *p) { __asm__("movl $1, (%rdi)\n" body "ret\n"); }

ASM(vec, "pcmpeqd %xmm0, %xmm0\n movdqu %xmm0, (%rdi)\n movl (%rdi), %eax\n")
ASM(masked, "pcmpeqd %xmm0, %xmm0\n pcmpeqd %xmm1, %xmm1\n maskmovdqu %xmm1, %xmm0\n movl (%rdi), %eax\n")
ASM(x87, "fld1\n fstps (%rdi)\n movl (%rdi), %eax\n")
ASM(saved, "movl $7, 8(%rdi)\n fxsave (%rdi)\n movl (%rdi), %eax\n")
ASM(strings, "movq %rdi, %rdx\n movl $9, %eax\n movl $3, %ecx\n rep stosl\n movl (%rdx), %eax\n")
ASM(swapped, "movl $1, %eax\n movl $6, %ecx\n lock cmpxchgl %ecx, (%rdi)\n movl (%rdi), %eax\n")
/* pipe2(p, 0): the kernel writes both numbers */
ASM(kernel, "movl $293, %eax\n xorl %esi, %esi\n syscall\n movl (%rdi), %eax\n")

long below(void) { return -2147483649L; }
long above(void) { return 4294967298L; }
long minus(void) { return -5; }
unsigned top(void) { return 4294967295u; }
