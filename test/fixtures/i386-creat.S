// i386-creat: creates ~/i386 through i386's int 0x80, whose calls the
// trace does not record. Embedded in x86.sh; rebuild with:
//   zig cc -target x86-linux-musl -nostdlib -static -s -o i386-creat i386-creat.S
	.text
	.global _start
_start:
	mov	$8, %eax			// creat
	mov	$path, %ebx
	mov	$0644, %ecx
	int	$0x80
	mov	$1, %eax			// exit
	xor	%ebx, %ebx
	int	$0x80
	.section .rodata
path:	.asciz "/home/user/i386"
