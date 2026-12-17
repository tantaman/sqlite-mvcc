	.text
	.intel_syntax noprefix
	.file	"direct_inbounds.ll"
	.globl	process_packet                  # -- Begin function process_packet
	.p2align	4, 0x90
	.type	process_packet,@function
process_packet:                         # @process_packet
# %bb.0:                                # %entry
	mov	eax, -2
	cmp	rsi, 8
	jb	.LBB0_4
# %bb.1:                                # %entry
	add	rsi, -2
	cmp	rsi, rdx
	jb	.LBB0_4
# %bb.2:                                # %body
	mov	eax, -1
	cmp	byte ptr [rdi], -86
	jne	.LBB0_4
# %bb.3:                                # %good
	mov	byte ptr [rdi + 1], 1
	movzx	eax, word ptr [rdi + rdx]
.LBB0_4:                                # %common.ret
	ret
.Lfunc_end0:
	.size	process_packet, .Lfunc_end0-process_packet
                                        # -- End function
	.section	".note.GNU-stack","",@progbits
	.addrsig
