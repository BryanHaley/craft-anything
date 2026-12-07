# Every class of 32-bit PowerPC instruction the decoder reads, for the listing test: integer,
# rotates, loads and stores, CR logic, branches, SPRs, the FPU, caches, traps and the supervisor
# instructions. Written for this test. (Paired singles aren't here: LLVM can't assemble them.)
	.text
start:
	addi 3, 0, 100
	addi 0, 3, 1
	addi 3, 1, 0
	addi 3, 4, -32768
	addis 3, 3, -1
	addis 3, 0, -32768
	addis 3, 0, 0x1234
	addic 3, 4, 1
	addic. 3, 4, -1
	subfic 3, 4, 10
	mulli 3, 4, -7
	cmpwi 7, 3, -5
	cmpwi 3, 0
	cmplwi 7, 3, 65535
	cmplwi 3, 5
	cmpw 1, 3, 4
	cmpw 3, 4
	cmplw 3, 4
	cmplw 6, 3, 4
	andi. 3, 4, 255
	andis. 3, 4, 0x8000
	ori 3, 4, 0x8000
	ori 0, 0, 0
	ori 3, 3, 0
	oris 3, 4, 1
	xori 3, 4, 1
	xori 0, 0, 0
	xoris 3, 4, 0xffff
	add 3, 4, 5
	add. 3, 4, 5
	addo 3, 4, 5
	addo. 3, 4, 5
	addc 3, 4, 5
	addco. 3, 4, 5
	adde 3, 4, 5
	addeo 3, 4, 5
	addze 3, 4
	addze. 3, 4
	addme 3, 4
	addmeo 3, 4
	subf 3, 4, 5
	subf. 3, 4, 5
	subfo 3, 4, 5
	subfo. 3, 4, 5
	subfc 3, 4, 5
	subfc. 3, 4, 5
	subfco 3, 4, 5
	subfe 3, 4, 5
	subfe. 3, 4, 5
	subfze 3, 4
	subfme 3, 4
	neg 3, 4
	neg. 3, 4
	nego 3, 4
	mullw 3, 4, 5
	mullw. 3, 4, 5
	mullwo 3, 4, 5
	mulhw 3, 4, 5
	mulhw. 3, 4, 5
	mulhwu 3, 4, 5
	divw 3, 4, 5
	divwu 3, 4, 5
	divwo. 3, 4, 5
	divwuo 3, 4, 5
	and 3, 4, 5
	and. 3, 4, 5
	andc 3, 4, 5
	or 3, 4, 5
	or 3, 4, 4
	or. 3, 4, 4
	or 1, 1, 1
	orc 3, 4, 5
	xor 3, 4, 5
	xor. 3, 3, 3
	nand 3, 4, 5
	nor 3, 4, 5
	nor 3, 4, 4
	nor. 3, 4, 4
	eqv 3, 4, 5
	slw 3, 4, 5
	slw. 3, 4, 5
	srw 3, 4, 5
	sraw 3, 4, 5
	srawi 3, 4, 31
	srawi. 3, 4, 0
	cntlzw 3, 4
	cntlzw. 3, 4
	extsb 3, 4
	extsb. 3, 4
	extsh 3, 4
	extsh. 3, 4
	rlwinm 3, 4, 0, 0, 31
	rlwinm 3, 4, 5, 0, 31
	rlwinm 3, 4, 3, 0, 28
	rlwinm 3, 4, 29, 3, 31
	rlwinm 3, 4, 1, 31, 31
	rlwinm 3, 4, 0, 24, 31
	rlwinm 3, 4, 0, 0, 23
	rlwinm 3, 4, 8, 0, 15
	rlwinm 3, 4, 24, 8, 15
	rlwinm 3, 4, 0, 5, 9
	rlwinm 3, 4, 0, 28, 3
	rlwinm. 3, 4, 2, 0, 29
	rlwinm. 3, 4, 0, 0, 31
	rlwinm. 3, 4, 7, 0, 31
	rlwinm. 3, 4, 0, 16, 31
	rlwinm. 3, 4, 31, 1, 31
	rlwinm 3, 4, 31, 31, 31
	rlwimi 3, 4, 8, 16, 23
	rlwimi 3, 4, 0, 0, 31
	rlwimi. 3, 4, 24, 0, 7
	rlwnm 3, 4, 5, 0, 31
	rlwnm. 3, 4, 5, 0, 31
	rlwnm 3, 4, 5, 1, 31
	rlwnm. 3, 4, 5, 16, 23
	lbz 3, 0(4)
	lbzu 3, 1(4)
	lbzx 3, 4, 5
	lbzux 3, 4, 5
	lhz 3, 2(4)
	lhzu 3, 2(4)
	lhzx 3, 4, 5
	lhzux 3, 4, 5
	lha 3, -2(4)
	lhau 3, 2(4)
	lhax 3, 4, 5
	lhaux 3, 4, 5
	lwz 3, -32768(0)
	lwz 0, 4(1)
	lwzu 3, 4(4)
	lwzx 3, 0, 5
	lwzx 3, 4, 5
	lwzux 3, 4, 5
	stb 3, 1(4)
	stbu 3, 1(4)
	stbx 3, 4, 5
	stbux 3, 4, 5
	sth 3, 1(4)
	sthu 3, 1(4)
	sthx 3, 4, 5
	sthux 3, 4, 5
	stw 3, 32767(4)
	stw 0, 20(1)
	stwu 1, -16(1)
	stwx 3, 4, 5
	stwux 1, 1, 0
	lhbrx 3, 4, 5
	lwbrx 3, 4, 5
	sthbrx 3, 4, 5
	stwbrx 3, 4, 5
	lmw 13, -76(1)
	stmw 29, -12(1)
	lswi 3, 4, 8
	lswi 5, 0, 0
	stswi 3, 4, 0
	lwarx 3, 4, 5
	lwarx 3, 4, 5, 1
	stwcx. 3, 4, 5
	lfs 1, 4(3)
	lfsu 1, 4(3)
	lfsx 1, 3, 4
	lfsux 1, 3, 4
	lfd 31, -8(1)
	lfdu 1, 8(3)
	lfdx 1, 3, 4
	lfdux 1, 3, 4
	stfs 1, 4(3)
	stfsu 1, 4(3)
	stfsx 1, 3, 4
	stfsux 1, 3, 4
	stfd 1, 8(3)
	stfdu 1, 8(3)
	stfdx 1, 3, 4
	stfdux 1, 3, 4
	stfiwx 1, 3, 4
	lfiwax 1, 3, 4
	lfiwzx 1, 3, 4
	crand 1, 2, 3
	crandc 1, 2, 3
	cror 1, 2, 3
	cror 1, 2, 2
	cror 6, 6, 6
	crxor 1, 2, 3
	crxor 1, 1, 1
	crxor 1, 2, 2
	crnand 1, 2, 3
	crnor 1, 2, 3
	crnor 1, 2, 2
	creqv 1, 2, 3
	creqv 1, 1, 1
	crorc 1, 2, 3
	mcrf 1, 7
	mcrf 0, 0
	mfcr 3
	mtcrf 0x80, 3
	mtcrf 0x01, 3
	mtcrf 0xff, 3
	mfspr 3, 1
	mfspr 3, 8
	mfspr 3, 9
	mfspr 3, 26
	mfspr 3, 27
	mfspr 3, 287
	mfspr 3, 272
	mfspr 3, 528
	mfspr 3, 543
	mfspr 3, 1008
	mfspr 3, 920
	mtspr 1, 3
	mtspr 8, 0
	mtspr 9, 12
	mtspr 22, 3
	mtspr 284, 3
	mtspr 272, 3
	mtspr 531, 3
	mtspr 1008, 3
	mtspr 912, 3
	mfspr 3, 268
	mftb 3
	mftbu 3
	mfmsr 3
	mtmsr 3
	mtmsr 3, 1
	mfsr 3, 1
	mtsr 15, 3
	mfsrin 3, 4
	mtsrin 3, 4
	tlbie 3
	tlbsync
	rfi
	sync
	lwsync
	isync
	eieio
	dcbf 3, 4
	dcbf 0, 4
	dcbi 3, 4
	dcbst 3, 4
	dcbt 3, 4
	dcbtst 3, 4
	dcbz 0, 4
	dcbz 3, 4
	dcba 3, 4
	icbi 3, 4
	tw 4, 3, 4
	tw 12, 3, 4
	tw 31, 0, 0
	tw 31, 3, 4
	tw 24, 3, 4
	tw 16, 3, 4
	twi 2, 3, 100
	twi 8, 3, -1
	twi 31, 0, 0
	twi 6, 3, 0
	sc
	b start
	ba 0x1000
	bl start
	bla 0x1000
	bl 1f
1:	mflr 30
	bcl 20, 31, 2f
2:	mflr 31
	blr
	blrl
	bctr
	bctrl
	bc 12, 2, start
	bc 4, 2, start
	bc 12, 28, start
	bc 4, 30, start
	bc 12, 0, start
	bc 12, 1, start
	bc 4, 1, start
	bc 4, 0, start
	bc 12, 3, start
	bc 4, 3, start
	bc 16, 0, start
	bc 18, 0, start
	bc 16, 2, start
	bc 20, 0, start
	bc 8, 2, start
	bc 0, 2, start
	bc 10, 2, start
	bc 2, 2, start
	bc 13, 2, start
	bc 15, 2, start
	bc 14, 2, start
	bc 5, 2, start
	bc 7, 2, start
	bc 6, 2, start
	bc 17, 0, start
	bc 19, 0, start
	bc 24, 0, start
	bc 25, 0, start
	bc 26, 0, start
	bc 27, 0, start
	bcl 20, 31, start
	bcl 12, 2, start
	bcl 16, 0, start
	bca 12, 2, 0x100
	bcla 12, 2, 0x100
	bca 16, 0, 0x200
	bclr 12, 2, 0
	bclr 4, 2, 0
	bclr 20, 0, 0
	bclr 16, 0, 0
	bclr 18, 0, 0
	bclr 24, 0, 0
	bclr 27, 0, 0
	bclrl 12, 2, 0
	bclrl 16, 0, 0
	bclr 12, 2, 1
	bclr 20, 2, 0
	bcctr 12, 2, 0
	bcctr 4, 28, 0
	bcctrl 12, 2, 0
	bcctr 20, 0, 1
	bcctr 20, 1, 0
	bclr 13, 2, 0
	bclr 15, 2, 0
	bclr 20, 0, 3
	fadd 1, 2, 3
	fadd. 1, 2, 3
	fadds 1, 2, 3
	fadds. 1, 2, 3
	fsub 1, 2, 3
	fsubs 1, 2, 3
	fmul 1, 2, 3
	fmuls 1, 2, 3
	fmuls. 1, 2, 3
	fdiv 1, 2, 3
	fdivs 1, 2, 3
	fmadd 1, 2, 3, 4
	fmadd. 1, 2, 3, 4
	fmadds 1, 2, 3, 4
	fmsub 1, 2, 3, 4
	fmsubs 1, 2, 3, 4
	fnmadd 1, 2, 3, 4
	fnmadds 1, 2, 3, 4
	fnmsub 1, 2, 3, 4
	fnmsubs 1, 2, 3, 4
	fsel 1, 2, 3, 4
	fsel. 1, 2, 3, 4
	fres 1, 2
	fres. 1, 2
	fre 1, 2
	frsqrte 1, 2
	frsqrtes 1, 2
	fsqrt 1, 2
	fsqrts 1, 2
	fmr 1, 2
	fmr. 1, 2
	fneg 1, 2
	fneg. 1, 2
	fabs 1, 2
	fnabs 1, 2
	frsp 1, 2
	frsp. 1, 2
	fctiw 1, 2
	fctiwz 1, 2
	fctiwz. 1, 2
	fctiwu 1, 2
	fctiwuz 1, 2
	frin 1, 2
	friz 1, 2
	frip 1, 2
	frim 1, 2
	fcpsgn 1, 2, 3
	fcmpu 0, 1, 2
	fcmpu 7, 1, 2
	fcmpo 1, 1, 2
	mffs 1
	mffs. 1
	mtfsf 255, 1
	mtfsf 1, 1
	mtfsf. 3, 1
	mtfsfi 7, 0
	mtfsfi 0, 15
	mtfsfi. 1, 3
	mtfsb0 31
	mtfsb1 30
	mcrfs 1, 2
	trap
