# RV32-only encodings for the listing test: compressed forms that exist only in RV32, and a
# 5-bit shift. Written for this test.
	.text
	.option rvc
start:
	c.jal start
	c.flw fa0, 4(a1)
	c.fsw fa1, 8(a2)
	c.flwsp fa2, 12(sp)
	c.fswsp fa3, 16(sp)
	.option norvc
	slli a0, a1, 31
	lui a0, 0x80000
	auipc a1, 0xfffff
	lw ra, 12(sp)
	sw ra, 12(sp)
	jal ra, start
	csrrs a0, mhartid, zero
