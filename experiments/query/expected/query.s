	.text
	.intel_syntax noprefix
	.file	"query.c"
	.globl	handle_query                    # -- Begin function handle_query
	.p2align	4, 0x90
	.type	handle_query,@function
handle_query:                           # @handle_query
	.cfi_startproc
# %bb.0:
	mov	eax, -1
	cmp	rdx, 18
	jb	.LBB0_20
# %bb.1:
	movzx	edx, word ptr [rsi]
	cmp	edx, 56065
	jne	.LBB0_20
# %bb.2:
	push	r15
	.cfi_def_cfa_offset 16
	push	r14
	.cfi_def_cfa_offset 24
	push	r13
	.cfi_def_cfa_offset 32
	push	r12
	.cfi_def_cfa_offset 40
	push	rbx
	.cfi_def_cfa_offset 48
	sub	rsp, 32
	.cfi_def_cfa_offset 80
	.cfi_offset rbx, -48
	.cfi_offset r12, -40
	.cfi_offset r13, -32
	.cfi_offset r14, -24
	.cfi_offset r15, -16
	mov	r14, rcx
	mov	r13, r8
	mov	r15, r9
	mov	rax, qword ptr [rsi + 2]
	mov	rbx, qword ptr [rsi + 10]
	lea	rdx, [rsp + 8]
	mov	r12, rdi
	mov	rsi, rax
	call	pool_pin@PLT
	test	eax, eax
	je	.LBB0_4
# %bb.3:
	mov	eax, -2
	jmp	.LBB0_19
.LBB0_4:
	mov	rax, qword ptr [rsp + 16]
	test	rax, rax
	je	.LBB0_5
# %bb.6:
	mov	rcx, qword ptr [rsp + 8]
	mov	rdx, r13
	sub	rdx, 16
	mov	rdi, r12
	jae	.LBB0_7
# %bb.12:
	mov	sil, 1
	cmp	qword ptr [rcx + 8], rbx
	jg	.LBB0_18
# %bb.13:
	lea	rsi, [rax - 1]
	add	rcx, 24
	xor	edx, edx
	.p2align	4, 0x90
.LBB0_15:                               # =>This Inner Loop Header: Depth=1
	cmp	rsi, rdx
	je	.LBB0_16
# %bb.14:                               #   in Loop: Header=BB0_15 Depth=1
	inc	rdx
	lea	r8, [rcx + 16]
	cmp	qword ptr [rcx], rbx
	mov	rcx, r8
	jle	.LBB0_15
	jmp	.LBB0_17
.LBB0_5:
	xor	esi, esi
	mov	rdi, r12
	jmp	.LBB0_18
.LBB0_7:
	add	rcx, 8
	mov	r8, rax
	neg	r8
	mov	sil, 1
	mov	r9d, 1
	mov	r10, r15
	mov	r11, r14
	jmp	.LBB0_8
	.p2align	4, 0x90
.LBB0_11:                               #   in Loop: Header=BB0_8 Depth=1
	cmp	r9, rax
	setb	sil
	add	rcx, 16
	lea	r14, [r8 + r9]
	inc	r14
	inc	r9
	cmp	r14, 1
	je	.LBB0_18
.LBB0_8:                                # =>This Inner Loop Header: Depth=1
	cmp	qword ptr [rcx], rbx
	jle	.LBB0_11
# %bb.9:                                #   in Loop: Header=BB0_8 Depth=1
	mov	r14, qword ptr [r10]
	cmp	r14, rdx
	ja	.LBB0_18
# %bb.10:                               #   in Loop: Header=BB0_8 Depth=1
	mov	rsi, qword ptr [rcx - 8]
	mov	qword ptr [r11 + r14], rsi
	mov	rsi, qword ptr [rcx]
	mov	qword ptr [r11 + r14 + 8], rsi
	add	r14, 16
	mov	qword ptr [r10], r14
	jmp	.LBB0_11
.LBB0_16:
	mov	rdx, rax
.LBB0_17:
	cmp	rdx, rax
	setb	sil
.LBB0_18:
	movzx	ebx, sil
	lea	rsi, [rsp + 8]
	call	pool_unpin@PLT
	mov	eax, ebx
	and	eax, 1
	neg	eax
.LBB0_19:
	add	rsp, 32
	.cfi_def_cfa_offset 48
	pop	rbx
	.cfi_def_cfa_offset 40
	pop	r12
	.cfi_def_cfa_offset 32
	pop	r13
	.cfi_def_cfa_offset 24
	pop	r14
	.cfi_def_cfa_offset 16
	pop	r15
	.cfi_def_cfa_offset 8
	.cfi_restore rbx
	.cfi_restore r12
	.cfi_restore r13
	.cfi_restore r14
	.cfi_restore r15
.LBB0_20:
	ret
.Lfunc_end0:
	.size	handle_query, .Lfunc_end0-handle_query
	.cfi_endproc
                                        # -- End function
	.ident	"Ubuntu clang version 18.1.3 (1ubuntu1)"
	.section	".note.GNU-stack","",@progbits
	.addrsig
