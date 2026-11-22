# Every RV64GC instruction class the decoder reads, for the listing test (assembled with
# llvm-mc, listed with llvm-objdump -M no-aliases). Written for this test.
	.text
	.option norvc
start:
	lui a0, 0x80000
	lui t6, 0xfffff
	auipc a1, 0x12
	auipc ra, 0
	jal ra, start
	jal zero, start
	jalr zero, 0(ra)
	jalr ra, 16(a5)
	jalr zero, -8(t0)
	beq a0, a1, start
	bne a0, zero, start
	blt a2, a3, start
	bge a4, a5, start
	bltu a6, a7, start
	bgeu s2, s3, start
	lb a0, -1(sp)
	lh a0, 2(sp)
	lw a0, 4(s0)
	ld ra, 2040(sp)
	lbu t0, 0(t1)
	lhu t2, -2048(t3)
	lwu t4, 12(t5)
	sb a0, 0(sp)
	sh a1, -2(sp)
	sw a2, 4(gp)
	sd s11, 8(tp)
	addi a0, zero, 1
	addi a0, a1, 0
	addi sp, sp, -2048
	slti a0, a1, -5
	sltiu a0, a1, 7
	xori a0, a1, -1
	ori a0, a1, 255
	andi a0, a1, 15
	slli a0, a1, 63
	srli a0, a1, 1
	srai a0, a1, 32
	addiw a0, a1, -1
	slliw a0, a1, 31
	srliw a0, a1, 3
	sraiw a0, a1, 4
	add a0, a1, a2
	sub a0, zero, a2
	sll a0, a1, a2
	slt a0, a1, a2
	sltu a0, a1, a2
	xor a0, a1, a2
	srl a0, a1, a2
	sra a0, a1, a2
	or a0, a1, a2
	and a0, a1, a2
	addw a0, a1, a2
	subw a0, a1, a2
	sllw a0, a1, a2
	srlw a0, a1, a2
	sraw a0, a1, a2
	mul a0, a1, a2
	mulh a0, a1, a2
	mulhsu a0, a1, a2
	mulhu a0, a1, a2
	div a0, a1, a2
	divu a0, a1, a2
	rem a0, a1, a2
	remu a0, a1, a2
	mulw a0, a1, a2
	divw a0, a1, a2
	divuw a0, a1, a2
	remw a0, a1, a2
	remuw a0, a1, a2
	fence rw, rw
	fence iorw, ow
	fence.tso
	fence.i
	ecall
	ebreak
	sret
	mret
	wfi
	sfence.vma zero, zero
	sfence.vma a0, a1
	csrrw zero, satp, a0
	csrrs a0, sstatus, zero
	csrrc zero, sie, a1
	csrrs a0, mhartid, zero
	csrrwi zero, stvec, 5
	csrrsi a0, sip, 2
	csrrci zero, mstatus, 8
	csrrs a0, 0x7c0, zero
	lr.w a0, (a1)
	sc.w a0, a2, (a1)
	lr.d.aq a0, (a1)
	sc.d.rl a0, a2, (a1)
	amoswap.w.aqrl a0, a2, (a1)
	amoadd.d a0, a2, (a1)
	amoxor.w a0, a2, (a1)
	amoand.d a0, a2, (a1)
	amoor.w a0, a2, (a1)
	amomin.d a0, a2, (a1)
	amomax.w a0, a2, (a1)
	amominu.d a0, a2, (a1)
	amomaxu.w a0, a2, (a1)
	flw fa0, 4(sp)
	fld fs0, -8(s0)
	fsw fa1, 0(a0)
	fsd ft0, 16(sp)
	fadd.s fa0, fa1, fa2
	fsub.d fa0, fa1, fa2, rtz
	fmul.s ft0, ft1, ft2
	fdiv.d fs1, fs2, fs3
	fsqrt.d fa0, fa1
	fsgnj.s fa0, fa1, fa2
	fsgnjn.d fa0, fa1, fa2
	fsgnjx.s fa0, fa1, fa1
	fmin.d fa0, fa1, fa2
	fmax.s fa0, fa1, fa2
	fcvt.s.d fa0, fa1
	fcvt.d.s fa0, fa1
	feq.d a0, fa1, fa2
	flt.s a0, fa1, fa2
	fle.d a0, fa1, fa2
	fcvt.w.d a0, fa0, rtz
	fcvt.lu.s a0, fa0
	fcvt.d.w fa0, a0
	fcvt.s.lu fa0, a1
	fmv.x.w a0, fa0
	fmv.x.d a0, fa0
	fmv.w.x fa0, a0
	fmv.d.x fa0, a0
	fclass.d a0, fa0
	fmadd.s fa0, fa1, fa2, fa3
	fmsub.d fa0, fa1, fa2, fa3
	fnmsub.s fa0, fa1, fa2, fa3
	fnmadd.d fa0, fa1, fa2, fa3
	.option rvc
cstart:
	c.addi4spn a0, sp, 16
	c.fld fa0, 8(a1)
	c.lw a2, 4(a3)
	c.ld a4, 248(a5)
	c.fsd fs1, 0(s0)
	c.sw s1, 124(a0)
	c.sd a1, 16(a2)
	c.nop
	c.addi a0, -1
	c.addiw a1, 31
	c.li a2, -32
	c.addi16sp sp, -512
	c.lui a3, 1
	c.lui a4, 0xfffe0
	c.srli a5, 63
	c.srai s0, 1
	c.andi s1, -16
	c.sub a0, a1
	c.xor a2, a3
	c.or a4, a5
	c.and s0, s1
	c.subw a0, a1
	c.addw a2, a3
	c.j cstart
	c.beqz a0, cstart
	c.bnez s1, cstart
	c.slli ra, 3
	c.fldsp fa0, 504(sp)
	c.lwsp ra, 252(sp)
	c.ldsp ra, 8(sp)
	c.jr ra
	c.jr a5
	c.mv a0, a1
	c.ebreak
	c.jalr t0
	c.add a0, a1
	c.fsdsp fs0, 8(sp)
	c.swsp ra, 4(sp)
	c.sdsp s0, 0(sp)
