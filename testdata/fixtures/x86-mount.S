// x86-mount: x86-64's mount(2), umount2, unshare and chroot by raw syscall,
// as Go programs (dockerd, containerd) make them, run as root. The trace
// must report the tmpfs mount (unmounted again), the chroot and the mount
// namespace, credited to x86-mount; the propagation-only remount of / is
// not reported, as on arm64. Static, no libc. Embedded in x86.sh; rebuild:
//   zig cc -target x86_64-linux-musl -nostdlib -static -s -o x86-mount x86-mount.S
	.text
	.global _start
_start:
	mov $83, %eax; lea dir(%rip), %rdi; mov $0755, %esi; syscall			// mkdir
	mov $165, %eax; lea none(%rip), %rdi; lea dir(%rip), %rsi; lea tmpfs(%rip), %rdx; xor %r10, %r10; xor %r8, %r8; syscall	// mount tmpfs
	mov $166, %eax; lea dir(%rip), %rdi; xor %esi, %esi; syscall			// umount2
	mov $272, %eax; mov $0x20000, %edi; syscall					// unshare(CLONE_NEWNS)
	mov $165, %eax; lea none(%rip), %rdi; lea root(%rip), %rsi; xor %edx, %edx; mov $0x44000, %r10; xor %r8, %r8; syscall	// mount("/", MS_REC|MS_PRIVATE)
	mov $161, %eax; lea root(%rip), %rdi; syscall					// chroot("/")
	mov $231, %eax; xor %edi, %edi; syscall
	.section .rodata
dir:	.asciz "/mnt/x86-mount"
none:	.asciz "none"
tmpfs:	.asciz "tmpfs"
root:	.asciz "/"
