/* Switches that Ghidra 12.2 can't follow, because GCC reads the number twice: once for the check and once for the jump.
   qualify-reader.sh exports it stripped and compares each case in the C with the number that the case hands to say(): case N
   says N + 1000, and the default says 999. Build it for x86-64 with gcc -O2.

   In nested, the second switch is only reached through the first. In shorter, the program never has the numbers 6 and 7, so the
   table has six entries and there is no check. In checked_call, a call through a table of functions follows a check, as a switch
   does, and its functions must stay functions of their own.

   The nine functions in assembly are ones where a proof is easily wrong. In two_ways, one way to the jump goes through a function
   that ends with a jump to another one, and has more cases. In from_two, the first entry of the table is case 2. In asks, the
   number is what a system call returned. In open_way, a jump that nobody knows leads to the switch with more numbers, and in
   hidden_way that jump is the only sign of them. In left_alone it could also be a call through a table of functions, so the export
   leaves it as it is. In either, a conditional move takes one of two numbers with their own limits. In one_way, the number is a
   multiple of 8 on one way and zero on the other, and its lowest three bits choose the case. So only case 0 is ever used, although
   the check lets five through. Ghidra knows that by itself. In sole, a jump that nobody knows leads to
   the same kind of switch with other numbers, so no case may go without a note. */
#include <stdio.h>
#include <string.h>
struct kinds { int more; unsigned char of[256]; };
static int said;
__attribute__((noinline, noclone, used)) static void say(int n) { said = said * 31 + n; printf("%d\n", said); }
#define SAY(n) case n: say(n + 1000); break;

/* In the order of the source. Behind the table of shorter, a zero has to come: Ghidra reads two entries too much there, and would
   take what follows for places in another function. */
#define HERE __attribute__((noinline, no_reorder)) static int
HERE plain(const struct kinds *kinds, const unsigned char *text) {
    while (*text) {
        switch (kinds->of[*text]) {
            SAY(0) SAY(1) SAY(2) SAY(4) SAY(5) SAY(7) SAY(8) SAY(9)
            case 12: case 14: say(1012); break;
            default: say(999);
        }
        text++;
    }
    return said;
}

HERE nested(const struct kinds *kinds, const unsigned char *text) {
    for (; *text; text++) {
        switch (kinds->of[*text]) {
            SAY(3) SAY(4) SAY(5)
            case 6:
                if (!*++text) return -1;
                switch (kinds->of[*text]) {
                    SAY(0) SAY(1) SAY(3) SAY(5) SAY(6) SAY(11)
                    default: say(999); return -2;
                }
                break;
            SAY(7) SAY(9) SAY(10)
            default: say(999);
        }
    }
    return said;
}

HERE shorter(const struct kinds *kinds, const unsigned char *text) {
    switch (kinds->of[*text] & 7) {
        SAY(0) SAY(1) SAY(2) SAY(3) SAY(4) SAY(5)
        default: __builtin_unreachable();
    }
    return said;
}

#define FUNCTION(n) __attribute__((noinline)) static int f##n(const struct kinds *kinds, const unsigned char *text) { \
    printf("function " #n " %d %d\n", kinds->more, text[n]); said += n; puts("end " #n); return said * n; }
FUNCTION(1) FUNCTION(2) FUNCTION(3) FUNCTION(4) FUNCTION(5)
static int (*const functions[5])(const struct kinds *, const unsigned char *) = {f1, f2, f3, f4, f5};
__attribute__((noinline)) static int checked_call(const struct kinds *kinds, const unsigned char *text) {
    if (kinds->of[*text] < 5) return functions[kinds->of[*text]](kinds, text);
    return -1;
}

int two_ways(const struct kinds *, const unsigned char *), from_two(const struct kinds *, const unsigned char *);
int asks(const struct kinds *, const unsigned char *), open_way(const struct kinds *, const unsigned char *);
int either(const struct kinds *, const unsigned char *), hidden_way(const struct kinds *, const unsigned char *);
int left_alone(const struct kinds *, const unsigned char *), one_way(const struct kinds *, const unsigned char *);
int sole(const struct kinds *, const unsigned char *);
#define TEXT(x) #x
#define CASE(name, n) "." #name TEXT(n) ": movl $1000+" #n ", %edi\n call say\n jmp ." #name "end\n"
#define ENTRY(name, table, n) ".long ." #name TEXT(n) " - ." #table "\n"
#define START(name) ".globl " #name "\n.type " #name ", @function\n" #name ":\n .cfi_startproc\n pushq %rbp\n .cfi_def_cfa_offset 16\n" \
    " pushq %rbx\n .cfi_def_cfa_offset 24\n subq $8, %rsp\n .cfi_def_cfa_offset 32\n"
#define END(name) "." #name "end: xorl %eax, %eax\n addq $8, %rsp\n popq %rbx\n popq %rbp\n ret\n .cfi_endproc\n.size " #name ", .-" #name "\n"
#define JUMP(table) " leaq ." #table "(%rip), %rcx\n movslq (%rcx,%rax,4), %rax\n addq %rcx, %rax\n jmp *%rax\n"
#define TABLE(table) ".section .rodata\n.balign 4\n." #table ":\n"
__asm__(".section .rodata\n.quad 0\n.text\n"
    ".type tail, @function\ntail: .cfi_startproc\n addl $7, %edi\n jmp say\n .cfi_endproc\n.size tail, .-tail\n"

    START(two_ways) " testl $1, (%rdi)\n je 1f\n movzbl (%rsi), %ebp\n cmpb $3, %bpl\n ja .two_waysend\n jmp 2f\n"
    "1: movzbl 1(%rsi), %ebp\n cmpl $6, %ebp\n ja .two_waysend\n movl %ebp, %edi\n call tail\n"
    "2: movzbl %bpl, %eax\n" JUMP(ways)
    CASE(two_ways, 0) CASE(two_ways, 1) CASE(two_ways, 2) CASE(two_ways, 3) CASE(two_ways, 4) CASE(two_ways, 5) CASE(two_ways, 6)
    END(two_ways) TABLE(ways) ENTRY(two_ways, ways, 0) ENTRY(two_ways, ways, 1) ENTRY(two_ways, ways, 2) ENTRY(two_ways, ways, 3)
    ENTRY(two_ways, ways, 4) ENTRY(two_ways, ways, 5) ENTRY(two_ways, ways, 6) ".text\n"

    START(from_two) " movzbl (%rsi), %eax\n movl $2, %ebx\n cmpb $97, %al\n je 1f\n movl $3, %ebx\n cmpb $113, %al\n je 1f\n"
    " movl $5, %ebx\n cmpb $122, %al\n je 1f\n movl $4, %ebx\n cmpb $48, %al\n je 1f\n movl $6, %ebx\n"
    "1: movl (%rdi), %edi\n call tail\n addl $-2, %ebx\n movl %ebx, %eax\n" JUMP(two)
    CASE(from_two, 2) CASE(from_two, 3) CASE(from_two, 4) CASE(from_two, 5) CASE(from_two, 6)
    END(from_two) TABLE(two) ENTRY(from_two, two, 2) ENTRY(from_two, two, 3) ENTRY(from_two, two, 4) ENTRY(from_two, two, 5)
    ENTRY(from_two, two, 6) ".text\n"

    START(asks) " movzbl (%rsi), %edi\n movl $3, %eax\n syscall\n cmpl $5, %eax\n ja .asksend\n movl %eax, %eax\n" JUMP(call)
    CASE(asks, 0) CASE(asks, 1) CASE(asks, 2) CASE(asks, 3) CASE(asks, 4) CASE(asks, 5)
    END(asks) TABLE(call) ENTRY(asks, call, 0) ENTRY(asks, call, 1) ENTRY(asks, call, 2) ENTRY(asks, call, 3) ENTRY(asks, call, 4)
    ENTRY(asks, call, 5) ".text\n"

    START(open_way) " xorl %ebx, %ebx\n cmpb $9, 5(%rdi)\n je 2f\n movl $1, %ebx\n cmpb $8, 5(%rdi)\n je 2f\n movl (%rdi), %eax\n" JUMP(first)
    ".open_first0: movl $2, %ebx\n jmp 2f\n.open_first1: movl $3, %ebx\n jmp 2f\n"
    ".open_first2: movl $4, %ebx\n jmp 2f\n.open_first3: movl $5, %ebx\n"
    "2: movl (%rsi), %edi\n call tail\n movl %ebx, %eax\n" JUMP(open)
    CASE(open_way, 0) CASE(open_way, 1) CASE(open_way, 2) CASE(open_way, 3) CASE(open_way, 4) CASE(open_way, 5)
    END(open_way) TABLE(first) ENTRY(open_first, first, 0) ENTRY(open_first, first, 1) ENTRY(open_first, first, 2) ENTRY(open_first, first, 3)
    TABLE(open) ENTRY(open_way, open, 0) ENTRY(open_way, open, 1) ENTRY(open_way, open, 2) ENTRY(open_way, open, 3) ENTRY(open_way, open, 4)
    ENTRY(open_way, open, 5) ".text\n"

    START(either) " movzbl (%rsi), %eax\n cmpl $7, %eax\n ja .eitherend\n movzbl 1(%rsi), %ecx\n cmpl $3, %ecx\n ja .eitherend\n"
    " cmpl $9, (%rdi)\n cmovel %ecx, %eax\n" JUMP(one)
    CASE(either, 0) CASE(either, 1) CASE(either, 2) CASE(either, 3) CASE(either, 4) CASE(either, 5) CASE(either, 6) CASE(either, 7)
    END(either) TABLE(one) ENTRY(either, one, 0) ENTRY(either, one, 1) ENTRY(either, one, 2) ENTRY(either, one, 3) ENTRY(either, one, 4)
    ENTRY(either, one, 5) ENTRY(either, one, 6) ENTRY(either, one, 7) ".text\n"

    START(hidden_way) " cmpb $9, 5(%rdi)\n je 1f\n movzbl (%rsi), %ebx\n cmpl $3, %ebx\n ja .hidden_wayend\n"
    "2: movl %ebx, %eax\n" JUMP(hidden)
    "1: movl (%rdi), %eax\n" JUMP(late)
    ".hidden_late0: movl $4, %ebx\n jmp 2b\n.hidden_late1: movl $5, %ebx\n jmp 2b\n"
    CASE(hidden_way, 0) CASE(hidden_way, 1) CASE(hidden_way, 2) CASE(hidden_way, 3) CASE(hidden_way, 4) CASE(hidden_way, 5)
    END(hidden_way) TABLE(late) ENTRY(hidden_late, late, 0) ENTRY(hidden_late, late, 1)
    TABLE(hidden) ENTRY(hidden_way, hidden, 0) ENTRY(hidden_way, hidden, 1) ENTRY(hidden_way, hidden, 2) ENTRY(hidden_way, hidden, 3)
    ENTRY(hidden_way, hidden, 4) ENTRY(hidden_way, hidden, 5) ".text\n"

    START(left_alone) " cmpb $9, 5(%rdi)\n je 1f\n movzbl (%rsi), %ebx\n cmpl $3, %ebx\n ja .left_aloneend\n"
    "2: movl %ebx, %eax\n" JUMP(left)
    "1: movzbl 1(%rsi), %eax\n cmpl $1, %eax\n ja .left_aloneend\n movzbl 2(%rsi), %ecx\n cmpl $1, %ecx\n ja .left_aloneend\n"
    " cmpl $7, (%rdi)\n cmovel %ecx, %eax\n" JUMP(pick)
    ".left_pick0: endbr64\n movl $4, %ebx\n jmp 2b\n.left_pick1: endbr64\n movl $5, %ebx\n jmp 2b\n"
    CASE(left_alone, 0) CASE(left_alone, 1) CASE(left_alone, 2) CASE(left_alone, 3) CASE(left_alone, 4) CASE(left_alone, 5)
    END(left_alone) TABLE(pick) ENTRY(left_pick, pick, 0) ENTRY(left_pick, pick, 1) ".long 0, 0, 0\n"
    TABLE(left) ENTRY(left_alone, left, 0) ENTRY(left_alone, left, 1) ENTRY(left_alone, left, 2) ENTRY(left_alone, left, 3)
    ENTRY(left_alone, left, 4) ENTRY(left_alone, left, 5) ".text\n"

    START(sole) " movq %rdi, %rbx\n cmpb $9, 5(%rdi)\n je 3f\n movzbl (%rsi), %eax\n cmpb $9, 1(%rsi)\n ja 2f\n shll $3, %eax\n"
    "1: movl %eax, %edx\n movb %al, 5(%rbx)\n andl $7, %edx\n cmpb $4, %dl\n ja .soleend\n movzbl %dl, %eax\n" JUMP(st)
    "2: movzbl 4(%rbx), %eax\n shrb $3, %al\n jne .soleend\n jmp 1b\n"
    "3: movl (%rdi), %eax\n" JUMP(sp)
    ".sole_pick0: movl $1, %eax\n jmp 1b\n.sole_pick1: movl $3, %eax\n jmp 1b\n"
    CASE(sole, 0) CASE(sole, 1) CASE(sole, 2) CASE(sole, 3) CASE(sole, 4)
    END(sole) TABLE(sp) ENTRY(sole_pick, sp, 0) ENTRY(sole_pick, sp, 1) ".long 0, 0, 0\n"
    TABLE(st) ENTRY(sole, st, 0) ENTRY(sole, st, 1) ENTRY(sole, st, 2) ENTRY(sole, st, 3) ENTRY(sole, st, 4) ".text\n"

    START(one_way) " movq %rdi, %rbx\n movzbl (%rsi), %eax\n cmpb $9, 1(%rsi)\n ja 2f\n shll $3, %eax\n"
    "1: movl %eax, %edx\n movb %al, 5(%rbx)\n andl $7, %edx\n cmpb $4, %dl\n ja .one_wayend\n movzbl %dl, %eax\n" JUMP(same)
    "2: movzbl 4(%rbx), %eax\n shrb $3, %al\n jne .one_wayend\n jmp 1b\n"
    CASE(one_way, 0) CASE(one_way, 1) CASE(one_way, 2) CASE(one_way, 3) CASE(one_way, 4)
    END(one_way) TABLE(same) ENTRY(one_way, same, 0) ENTRY(one_way, same, 1) ENTRY(one_way, same, 2) ENTRY(one_way, same, 3)
    ENTRY(one_way, same, 4) ".text\n");

/* An earlier check leaves fewer numbers than the one that GCC puts before the jump. */
static volatile int seen;
HERE earlier(const struct kinds *kinds, const unsigned char *text) {
    int n = kinds->more;
    if (n < 2 || n > 9) return text[0];
    seen++;
    switch (n) { SAY(2) SAY(3) SAY(4) SAY(5) SAY(6) SAY(7) SAY(8) SAY(9) }
    return n;
}

static const struct { const char *name; int (*run)(const struct kinds *, const unsigned char *); } table[] = {
    {"a", plain}, {"b", nested}, {"c", shorter}, {"d", checked_call},
    {"e", two_ways}, {"f", from_two}, {"g", asks}, {"h", open_way},
    {"i", either}, {"j", hidden_way}, {"k", earlier}, {"l", left_alone},
    {"m", one_way}, {"n", sole}};
int main(int count, char **words) {
    static struct kinds kinds;
    int sum = 0;
    for (int i = 0; i < 256; i++) kinds.of[i] = words[0][i % 3] % 15;
    for (int i = 0; i < 14; i++) if (!strcmp(words[0], table[i].name)) sum += table[i].run(&kinds, (const unsigned char *) words[count - 1]);
    return sum;
}
