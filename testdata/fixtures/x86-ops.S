// x86-ops: file changes through x86-64's legacy calls (the ones arm64 has
// only as *at), then fork and exec. Static, no libc. Embedded in x86.sh;
// rebuild with:
//   zig cc -target x86_64-linux-musl -nostdlib -static -s -o x86-ops x86-ops.S
	.text
	.global _start
_start:
	mov	%rsp, %r15			// argc, argv, envp
	mov	$83, %eax; lea dir(%rip), %rdi; mov $0755, %esi; syscall	// mkdir
	mov	$85, %eax; lea fa(%rip), %rdi; mov $0644, %esi; syscall	// creat
	mov	%rax, %rdi; mov $3, %eax; syscall				// close
	mov	$2, %eax; lea fb(%rip), %rdi; mov $0x241, %esi; mov $0644, %edx; syscall	// open O_WRONLY|O_CREAT|O_TRUNC
	mov	%rax, %rdi; mov $3, %eax; syscall
	mov	$82, %eax; lea fb(%rip), %rdi; lea fc(%rip), %rsi; syscall	// rename
	mov	$86, %eax; lea fa(%rip), %rdi; lea fd(%rip), %rsi; syscall	// link
	mov	$88, %eax; lea ta(%rip), %rdi; lea fe(%rip), %rsi; syscall	// symlink
	mov	$90, %eax; lea fa(%rip), %rdi; mov $0755, %esi; syscall	// chmod
	mov	$87, %eax; lea fd(%rip), %rdi; syscall				// unlink
	mov	$132, %eax; lea fc(%rip), %rdi; xor %esi, %esi; syscall	// utime
	mov	$83, %eax; lea ff(%rip), %rdi; mov $0755, %esi; syscall	// mkdir
	mov	$84, %eax; lea ff(%rip), %rdi; syscall				// rmdir
	mov	$57, %eax; syscall						// fork
	test	%rax, %rax
	jnz	parent
	mov	$59, %eax; lea tru(%rip), %rdi; lea targv(%rip), %rsi
	mov	(%r15), %rcx; lea 16(%r15,%rcx,8), %rdx; syscall		// execve("/bin/true", ..., envp)
	mov	$60, %eax; mov $127, %edi; syscall
parent:
	mov	$61, %eax; mov $-1, %rdi; xor %esi, %esi; xor %edx, %edx; xor %r10, %r10; syscall	// wait4
	mov	$231, %eax; xor %edi, %edi; syscall				// exit_group
	.section .rodata
dir:	.asciz "/home/user/x86"
fa:	.asciz "/home/user/x86/a"
fb:	.asciz "/home/user/x86/b"
fc:	.asciz "/home/user/x86/c"
fd:	.asciz "/home/user/x86/d"
fe:	.asciz "/home/user/x86/e"
ff:	.asciz "/home/user/x86/f"
ta:	.asciz "a"
tru:	.asciz "/bin/true"
	.data
	.balign 8
targv:	.quad tru, 0
