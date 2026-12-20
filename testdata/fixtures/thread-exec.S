// thread-exec PATH ARGS...: exec PATH from a second thread, not the thread
// group leader (which sleeps until the exec ends it). aarch64, no libc.
// Embedded in pids.sh; rebuild with:
//   zig cc -target aarch64-linux-musl -nostdlib -static -s -o thread-exec thread-exec.S
	.text
	.global _start
_start:
	ldr	x9, [sp]		// argc
	add	x10, sp, #8		// argv
	add	x11, x10, x9, lsl #3
	add	x11, x11, #8		// envp
	// clone(CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM, stack, 0, 0, 0)
	movz	x0, #0x0f00
	movk	x0, #0x5, lsl #16
	adr	x1, stack_top
	mov	x2, #0
	mov	x3, #0
	mov	x4, #0
	mov	x8, #220
	svc	#0
	cbz	x0, child
	cmp	x0, #0
	b.lt	fail
leader:
	adr	x0, second
	mov	x1, #0
	mov	x8, #101		// nanosleep
	svc	#0
	b	leader
child:
	ldr	x0, [x10, #8]		// argv[1]
	add	x1, x10, #8		// &argv[1]
	mov	x2, x11
	mov	x8, #221		// execve
	svc	#0
fail:
	mov	x0, #127
	mov	x8, #94			// exit_group
	svc	#0
second:
	.quad	1, 0
	.bss
	.balign	16
stack:
	.space	4096
stack_top:
