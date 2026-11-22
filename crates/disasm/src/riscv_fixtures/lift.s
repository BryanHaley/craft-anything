# A small RV64 function for the lifter test: a prologue and epilogue, a lui constant, a branch on
# two registers, a set-less-than and a CSR read. Written for this test.
	.text
	.option norvc
f:
	addi sp, sp, -16
	sd ra, 8(sp)
	sd s0, 0(sp)
	addi s0, sp, 16
	lui a1, 0x1
	beq a0, a1, 1f
	sltu a0, zero, a0
	csrrs a2, sstatus, zero
	add a0, a0, a2
1:
	ld ra, 8(sp)
	ld s0, 0(sp)
	addi sp, sp, 16
	jalr zero, 0(ra)
