	.text
	.intel_syntax noprefix
	.file	"tagged.ll"
	.globl	process_packet                  # -- Begin function process_packet
	.p2align	4, 0x90
	.type	process_packet,@function
process_packet:                         # @process_packet
# %bb.0:                                # %entry
	mov	eax, -2
	cmp	rsi, 8
	jb	.LBB0_7
# %bb.1:                                # %entry
	add	rsi, -2
	cmp	rsi, rdx
	jb	.LBB0_7
# %bb.2:                                # %call
	cmp	byte ptr [rdi], -86
	jne	.LBB0_3
# %bb.4:                                # %ok.i
	mov	byte ptr [rdi + 1], 1
	movzx	ecx, word ptr [rdi + rdx]
	xor	edx, edx
	mov	eax, -1
	test	dl, 1
	je	.LBB0_6
	jmp	.LBB0_7
.LBB0_3:
	mov	dl, 1
	xor	ecx, ecx
	mov	eax, -1
	test	dl, 1
	jne	.LBB0_7
.LBB0_6:                                # %cont
	movzx	eax, cx
.LBB0_7:                                # %common.ret
	ret
.Lfunc_end0:
	.size	process_packet, .Lfunc_end0-process_packet
                                        # -- End function
	.section	".note.GNU-stack","",@progbits
	.addrsig
