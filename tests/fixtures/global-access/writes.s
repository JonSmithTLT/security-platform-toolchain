# writes.c, compiled with GCC 8.5 of Rocky Linux 8: gcc -O2 -fno-inline -fno-asynchronous-unwind-tables -S writes.c
# Another compiler does not always make the joins in only_reads.
	.file	"writes.c"
	.text
	.p2align 4,,15
	.globl	load
	.type	load, @function
load:
	subq	$8, %rsp
	movq	%rdi, %rcx
	movl	$1, %edx
	movq	%rsi, %rdi
	movl	$16, %esi
	call	fread
	cmpq	$1, %rax
	setne	%al
	addq	$8, %rsp
	movzbl	%al, %eax
	ret
	.size	load, .-load
	.section	.rodata.str1.1,"aMS",@progbits,1
.LC0:
	.string	"seven"
	.text
	.p2align 4,,15
	.globl	use
	.type	use, @function
use:
	cmpq	$7, %rdi
	je	.L6
	ret
	.p2align 4,,10
	.p2align 3
.L6:
	movl	$.LC0, %edi
	jmp	puts
	.size	use, .-use
	.p2align 4,,15
	.globl	only_reads
	.type	only_reads, @function
only_reads:
	pushq	%r12
	movq	%rdi, %r12
	pushq	%rbp
	pushq	%rbx
	testq	%rsi, %rsi
	je	.L17
	movq	g+8(%rip), %rdi
	movslq	8(%rsi), %rax
	movq	%rsi, %rbx
	cmpq	%rax, %rdi
	jle	.L18
	xorl	%ebp, %ebp
	jmp	.L10
	.p2align 4,,10
	.p2align 3
.L13:
	addl	8(%rbx), %ebp
	movq	(%rbx), %rbx
	testq	%rbx, %rbx
	je	.L23
.L15:
	movq	g+8(%rip), %rdi
	movslq	8(%rbx), %rax
	cmpq	%rax, %rdi
	jle	.L24
.L10:
	addq	%rax, %rdi
	call	use
	movslq	g+16(%rip), %rdi
	cmpl	$3, %edi
	jle	.L13
	call	use
	movq	(%rbx), %rbx
	addl	g+16(%rip), %ebp
	testq	%rbx, %rbx
	jne	.L15
.L23:
	leal	-1(%rbp), %ebx
.L8:
	cmpl	g+16(%rip), %ebp
	movl	%ebx, %eax
	jg	.L11
	jmp	.L7
	.p2align 4,,10
	.p2align 3
.L16:
	movq	g+8(%rip), %rdi
	call	use
	cmpl	%ebx, g+16(%rip)
	leal	-1(%rbx), %eax
	jge	.L7
	movl	%eax, %ebx
.L11:
	movq	%r12, %rdi
	call	fgetc
	cmpl	$-1, %eax
	jne	.L16
	movl	g+16(%rip), %eax
.L7:
	popq	%rbx
	popq	%rbp
	popq	%r12
	ret
	.p2align 4,,10
	.p2align 3
.L24:
	leal	-1(%rbp), %ebx
.L9:
	call	use
	jmp	.L8
.L17:
	movl	$-1, %ebx
	xorl	%ebp, %ebp
	jmp	.L8
.L18:
	movl	$-1, %ebx
	xorl	%ebp, %ebp
	jmp	.L9
	.size	only_reads, .-only_reads
	.p2align 4,,15
	.globl	writes_in_a_loop
	.type	writes_in_a_loop, @function
writes_in_a_loop:
	pushq	%rbp
	movq	%rdi, %rbp
	pushq	%rbx
	subq	$24, %rsp
.L26:
	movq	%rbp, %rdi
	call	fgetc
	movl	%eax, %ebx
	cmpl	$-1, %eax
	je	.L35
	cmpl	$2, %ebx
	je	.L27
	cmpl	$3, %ebx
	je	.L28
	cmpl	$1, %ebx
	je	.L36
	movl	$4, %ebx
.L25:
	addq	$24, %rsp
	movl	%ebx, %eax
	popq	%rbx
	popq	%rbp
	ret
	.p2align 4,,10
	.p2align 3
.L27:
	movl	$2, %edi
	call	use
	jmp	.L26
	.p2align 4,,10
	.p2align 3
.L36:
	movq	%rsp, %rsi
	movq	%rbp, %rdi
	call	load
	testl	%eax, %eax
	jne	.L25
	cmpl	$8, 8(%rsp)
	jne	.L33
	movq	(%rsp), %rax
	movq	%rax, g(%rip)
	jmp	.L26
	.p2align 4,,10
	.p2align 3
.L28:
	movq	%rsp, %rsi
	movq	%rbp, %rdi
	call	load
	testl	%eax, %eax
	jne	.L25
	movslq	8(%rsp), %rdi
	call	use
	jmp	.L26
	.p2align 4,,10
	.p2align 3
.L35:
	xorl	%ebx, %ebx
	jmp	.L25
.L33:
	movl	$2, %ebx
	jmp	.L25
	.size	writes_in_a_loop, .-writes_in_a_loop
	.p2align 4,,15
	.globl	writes_back
	.type	writes_back, @function
writes_back:
	pushq	%rbx
	movq	g+8(%rip), %rbx
	movq	%rdi, g+8(%rip)
	movl	$1, %edi
	call	use
	movq	%rbx, g+8(%rip)
	popq	%rbx
	ret
	.size	writes_back, .-writes_back
	.p2align 4,,15
	.globl	restores
	.type	restores, @function
restores:
	pushq	%rbx
	movslq	g+16(%rip), %rdi
	movq	g(%rip), %rbx
	call	use
	movq	%rbx, g(%rip)
	popq	%rbx
	ret
	.size	restores, .-restores
	.p2align 4,,15
	.globl	names
	.type	names, @function
names:
	movdqa	.LC1(%rip), %xmm0
	movups	%xmm0, g+32(%rip)
	movdqa	.LC2(%rip), %xmm0
	movups	%xmm0, g+48(%rip)
	ret
	.size	names, .-names
	.section	.rodata.str1.1
.LC3:
	.string	"rb"
	.section	.text.startup,"ax",@progbits
	.p2align 4,,15
	.globl	main
	.type	main, @function
main:
	pushq	%rbp
	movq	%rsi, %rax
	movl	$.LC3, %esi
	pushq	%rbx
	movl	%edi, %ebx
	subq	$24, %rsp
	movl	%edi, 8(%rsp)
	movq	(%rax), %rdi
	movq	$0, (%rsp)
	call	fopen
	movq	%rax, %rbp
	movl	$1, %eax
	testq	%rbp, %rbp
	je	.L42
	movslq	%ebx, %rdi
	call	writes_back
	call	restores
	call	names
	movq	%rsp, %rsi
	movq	%rbp, %rdi
	call	only_reads
	movq	%rbp, %rdi
	movl	%eax, %ebx
	call	writes_in_a_loop
	addl	%ebx, %eax
.L42:
	addq	$24, %rsp
	popq	%rbx
	popq	%rbp
	ret
	.size	main, .-main
	.comm	g,80,32
	.section	.rodata.cst16,"aM",@progbits,16
	.align 16
.LC1:
	.quad	8007511657925189729
	.quad	8751745772937289830
	.align 16
.LC2:
	.quad	7018969010217120813
	.quad	3347144728136343922
	.ident	"GCC: (GNU) 8.5.0 20210514 (Red Hat 8.5.0-31)"
	.section	.note.GNU-stack,"",@progbits
