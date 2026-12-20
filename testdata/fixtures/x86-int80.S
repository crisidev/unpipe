// x86-int80: an x86-64 program that makes a 32-bit call (int 0x80, i386's
// creat) to make ~/int80: the trace does not decode such calls, so the run
// must be marked incomplete, naming x86-int80, and the file untraced. Linked
// at a fixed address below 4 GiB (int 0x80 takes 32-bit pointers). Static,
// no libc. Embedded in x86.sh; rebuild with:
//   zig cc -target x86_64-linux-musl -nostdlib -static -no-pie -s -o x86-int80 x86-int80.S
	.text
	.global _start
_start:
	mov	$8, %eax; lea path(%rip), %ebx; mov $0644, %ecx; int $0x80	// creat (i386)
	mov	$231, %eax; xor %edi, %edi; syscall				// exit_group
	.section .rodata
path:	.asciz "/home/user/int80"
