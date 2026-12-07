# The 64-bit PowerPC instructions the decoder reads beyond the 32-bit set, for the listing test,
# assembled both big-endian and little-endian: doubleword arithmetic, compares, loads and stores,
# rotates, traps and moves; the newer integer instructions; AltiVec and the VSX operations
# compilers emit; and a few 32-bit instructions again to check the byte order. Written for this
# test.
	.text
start:
	addi 3, 4, -16
	lis 3, -32768
	addis 3, 2, -1
	cmpd 3, 4
	cmpd 7, 3, 4
	cmpld 3, 4
	cmpld 1, 3, 4
	cmpdi 3, -5
	cmpdi 2, 3, 100
	cmpldi 3, 65535
	cmpldi 5, 3, 0
	cmpw 3, 4
	cmplwi 3, 5
	mulld 3, 4, 5
	mulld. 3, 4, 5
	mulldo 3, 4, 5
	mulhd 3, 4, 5
	mulhdu 3, 4, 5
	mulhdu. 3, 4, 5
	divd 3, 4, 5
	divdu 3, 4, 5
	divdo. 3, 4, 5
	divde 3, 4, 5
	divdeu 3, 4, 5
	divwe 3, 4, 5
	divweu 3, 4, 5
	modsd 3, 4, 5
	modud 3, 4, 5
	modsw 3, 4, 5
	moduw 3, 4, 5
	sld 3, 4, 5
	sld. 3, 4, 5
	srd 3, 4, 5
	srad 3, 4, 5
	srad. 3, 4, 5
	sradi 3, 4, 0
	sradi 3, 4, 31
	sradi 3, 4, 32
	sradi. 3, 4, 63
	cntlzd 3, 4
	cntlzd. 3, 4
	cnttzd 3, 4
	cnttzw 3, 4
	extsw 3, 4
	extsw. 3, 4
	popcntb 3, 4
	popcntw 3, 4
	popcntd 3, 4
	cmpb 3, 4, 5
	isel 3, 4, 5, 0
	isel 3, 4, 5, 1
	isel 3, 4, 5, 2
	isel 3, 4, 5, 3
	isel 3, 0, 5, 30
	rldicl 3, 4, 0, 0
	rldicl 3, 4, 8, 0
	rldicl 3, 4, 0, 32
	rldicl 3, 4, 56, 8
	rldicl 3, 4, 1, 1
	rldicl. 3, 4, 0, 0
	rldicl. 3, 4, 0, 48
	rldicl. 3, 4, 3, 7
	rldicr 3, 4, 0, 63
	rldicr 3, 4, 8, 55
	rldicr 3, 4, 63, 0
	rldicr 3, 4, 1, 1
	rldicr. 3, 4, 8, 55
	rldic 3, 4, 2, 30
	rldic. 3, 4, 0, 0
	rldimi 3, 4, 32, 0
	rldimi. 3, 4, 63, 63
	rldcl 3, 4, 5, 0
	rldcl 3, 4, 5, 32
	rldcl. 3, 4, 5, 0
	rldcr 3, 4, 5, 63
	rldcr. 3, 4, 5, 0
	ld 3, 8(4)
	ld 3, -8(1)
	ld 2, 24(1)
	ld 3, 0(0)
	ldu 3, 8(4)
	lwa 3, 8(4)
	lwa 3, -4(4)
	std 3, 8(4)
	std 0, 16(1)
	stdu 1, -128(1)
	stdu 1, -32768(1)
	ldx 3, 4, 5
	ldux 3, 4, 5
	stdx 3, 4, 5
	stdux 3, 4, 5
	lwax 3, 4, 5
	lwaux 3, 4, 5
	ldarx 3, 4, 5
	ldarx 3, 4, 5, 1
	stdcx. 3, 4, 5
	ldbrx 3, 4, 5
	stdbrx 3, 4, 5
	lwzx 3, 0, 5
	td 4, 3, 4
	td 31, 0, 0
	td 12, 3, 4
	tdi 16, 3, -100
	tdi 31, 0, 0
	tdi 5, 3, 7
	mtmsrd 3
	mtmsrd 3, 1
	mfmsr 3
	mtmsr 3
	rfid
	tlbiel 3
	slbie 3
	slbia
	mfocrf 3, 128
	mfocrf 3, 1
	mtocrf 128, 3
	mtocrf 4, 3
	mtcrf 0xff, 3
	fcfid 1, 2
	fcfid. 1, 2
	fcfidu 1, 2
	fcfids 1, 2
	fcfidus 1, 2
	fctid 1, 2
	fctidz 1, 2
	fctidu 1, 2
	fctiduz 1, 2
	lvx 2, 3, 4
	lvx 2, 0, 4
	lvxl 2, 3, 4
	lvebx 2, 3, 4
	lvehx 2, 3, 4
	lvewx 2, 3, 4
	lvsl 2, 3, 4
	lvsr 2, 3, 4
	stvx 2, 3, 4
	stvxl 2, 3, 4
	stvebx 2, 3, 4
	stvehx 2, 3, 4
	stvewx 2, 3, 4
	vaddubm 1, 2, 3
	vadduhm 1, 2, 3
	vadduwm 1, 2, 3
	vaddudm 1, 2, 3
	vaddcuw 1, 2, 3
	vaddubs 1, 2, 3
	vadduhs 1, 2, 3
	vadduws 1, 2, 3
	vaddsbs 1, 2, 3
	vaddshs 1, 2, 3
	vaddsws 1, 2, 3
	vsububm 1, 2, 3
	vsubuhm 1, 2, 3
	vsubuwm 1, 2, 3
	vsubudm 1, 2, 3
	vsubcuw 1, 2, 3
	vsububs 1, 2, 3
	vsubuhs 1, 2, 3
	vsubuws 1, 2, 3
	vsubsbs 1, 2, 3
	vsubshs 1, 2, 3
	vsubsws 1, 2, 3
	vmaxub 1, 2, 3
	vmaxuh 1, 2, 3
	vmaxuw 1, 2, 3
	vmaxsb 1, 2, 3
	vmaxsh 1, 2, 3
	vmaxsw 1, 2, 3
	vminub 1, 2, 3
	vminuh 1, 2, 3
	vminuw 1, 2, 3
	vminsb 1, 2, 3
	vminsh 1, 2, 3
	vminsw 1, 2, 3
	vavgub 1, 2, 3
	vavguh 1, 2, 3
	vavguw 1, 2, 3
	vavgsb 1, 2, 3
	vavgsh 1, 2, 3
	vavgsw 1, 2, 3
	vrlb 1, 2, 3
	vrlh 1, 2, 3
	vrlw 1, 2, 3
	vslb 1, 2, 3
	vslh 1, 2, 3
	vslw 1, 2, 3
	vsl 1, 2, 3
	vsrb 1, 2, 3
	vsrh 1, 2, 3
	vsrw 1, 2, 3
	vsr 1, 2, 3
	vsrab 1, 2, 3
	vsrah 1, 2, 3
	vsraw 1, 2, 3
	vslo 1, 2, 3
	vsro 1, 2, 3
	vand 1, 2, 3
	vandc 1, 2, 3
	vor 1, 2, 3
	vor 1, 2, 2
	vxor 1, 2, 3
	vxor 1, 1, 1
	vnor 1, 2, 3
	vnor 1, 2, 2
	vmrghb 1, 2, 3
	vmrghh 1, 2, 3
	vmrghw 1, 2, 3
	vmrglb 1, 2, 3
	vmrglh 1, 2, 3
	vmrglw 1, 2, 3
	vmuloub 1, 2, 3
	vmulouh 1, 2, 3
	vmulosb 1, 2, 3
	vmulosh 1, 2, 3
	vmuleub 1, 2, 3
	vmuleuh 1, 2, 3
	vmulesb 1, 2, 3
	vmulesh 1, 2, 3
	vmuluwm 1, 2, 3
	vpkuhum 1, 2, 3
	vpkuwum 1, 2, 3
	vpkuhus 1, 2, 3
	vpkuwus 1, 2, 3
	vpkshus 1, 2, 3
	vpkswus 1, 2, 3
	vpkshss 1, 2, 3
	vpkswss 1, 2, 3
	vpkpx 1, 2, 3
	vupkhsb 1, 2
	vupkhsh 1, 2
	vupklsb 1, 2
	vupklsh 1, 2
	vaddfp 1, 2, 3
	vsubfp 1, 2, 3
	vmaxfp 1, 2, 3
	vminfp 1, 2, 3
	vmaddfp 1, 2, 3, 4
	vnmsubfp 1, 2, 3, 4
	vrefp 1, 2
	vrsqrtefp 1, 2
	vexptefp 1, 2
	vlogefp 1, 2
	vrfin 1, 2
	vrfiz 1, 2
	vrfip 1, 2
	vrfim 1, 2
	vcfux 1, 2, 3
	vcfsx 1, 2, 0
	vctuxs 1, 2, 31
	vctsxs 1, 2, 1
	vspltb 1, 2, 15
	vsplth 1, 2, 7
	vspltw 1, 2, 3
	vspltisb 1, -16
	vspltish 1, 15
	vspltisw 1, -1
	vspltisw 2, 0
	vperm 1, 2, 3, 4
	vsel 1, 2, 3, 4
	vsldoi 1, 2, 3, 8
	vsldoi 1, 2, 3, 0
	vmhaddshs 1, 2, 3, 4
	vmhraddshs 1, 2, 3, 4
	vmladduhm 1, 2, 3, 4
	vmsumubm 1, 2, 3, 4
	vmsummbm 1, 2, 3, 4
	vmsumuhm 1, 2, 3, 4
	vmsumuhs 1, 2, 3, 4
	vmsumshm 1, 2, 3, 4
	vmsumshs 1, 2, 3, 4
	vsum4ubs 1, 2, 3
	vsum4sbs 1, 2, 3
	vsum4shs 1, 2, 3
	vsum2sws 1, 2, 3
	vsumsws 1, 2, 3
	vcmpequb 1, 2, 3
	vcmpequb. 1, 2, 3
	vcmpequh 1, 2, 3
	vcmpequw. 1, 2, 3
	vcmpeqfp 1, 2, 3
	vcmpgefp. 1, 2, 3
	vcmpgtub 1, 2, 3
	vcmpgtuh 1, 2, 3
	vcmpgtuw 1, 2, 3
	vcmpgtfp 1, 2, 3
	vcmpgtsb 1, 2, 3
	vcmpgtsh. 1, 2, 3
	vcmpgtsw 1, 2, 3
	vcmpbfp 1, 2, 3
	mfvscr 1
	mtvscr 2
	lxvd2x 1, 3, 4
	lxvd2x 33, 0, 4
	stxvd2x 1, 3, 4
	stxvd2x 63, 3, 4
	lxvw4x 1, 3, 4
	stxvw4x 34, 3, 4
	lxvdsx 1, 3, 4
	lxsdx 1, 3, 4
	stxsdx 35, 3, 4
	lxsspx 1, 3, 4
	stxsspx 1, 3, 4
	lxsiwzx 1, 3, 4
	lxsiwax 40, 3, 4
	stxsiwx 1, 3, 4
	mfvsrd 3, 1
	mfvsrd 3, 33
	mfvsrwz 3, 2
	mfvsrwz 3, 34
	mtvsrd 1, 3
	mtvsrd 33, 3
	mtvsrwa 2, 3
	mtvsrwa 40, 3
	mtvsrwz 5, 3
	mtvsrwz 63, 3
	xsadddp 1, 2, 3
	xsadddp 33, 34, 35
	xssubdp 1, 2, 3
	xsmuldp 1, 2, 3
	xsdivdp 1, 2, 3
	xsaddsp 1, 2, 3
	xssubsp 1, 2, 3
	xsmulsp 1, 2, 3
	xsdivsp 1, 2, 3
	xsmaddadp 1, 2, 3
	xsmaddmdp 1, 2, 3
	xsmsubadp 1, 2, 3
	xsmsubmdp 1, 2, 3
	xsnmaddadp 1, 2, 3
	xsnmaddmdp 1, 2, 3
	xsnmsubadp 1, 2, 3
	xsnmsubmdp 1, 2, 3
	xsmaddasp 1, 2, 3
	xsmaddmsp 1, 2, 3
	xsmsubasp 1, 2, 3
	xsmsubmsp 1, 2, 3
	xsnmaddasp 1, 2, 3
	xsnmaddmsp 1, 2, 3
	xsnmsubasp 1, 2, 3
	xsnmsubmsp 1, 2, 3
	xsmaxdp 1, 2, 3
	xsmindp 1, 2, 3
	xscpsgndp 1, 2, 3
	xscmpudp 0, 1, 2
	xscmpudp 7, 33, 2
	xscmpodp 1, 1, 2
	xvadddp 1, 2, 3
	xvsubdp 1, 2, 3
	xvmuldp 1, 2, 3
	xvdivdp 1, 2, 3
	xvaddsp 1, 2, 3
	xvsubsp 1, 2, 3
	xvmulsp 1, 2, 3
	xvdivsp 1, 2, 3
	xvmaddadp 1, 2, 3
	xvmaddmdp 1, 2, 3
	xvmsubadp 1, 2, 3
	xvmsubmdp 1, 2, 3
	xvmaddasp 1, 2, 3
	xvmaddmsp 1, 2, 3
	xvmsubasp 1, 2, 3
	xvmsubmsp 1, 2, 3
	xvmaxdp 1, 2, 3
	xvmindp 1, 2, 3
	xvmaxsp 1, 2, 3
	xvminsp 1, 2, 3
	xvcpsgndp 1, 2, 3
	xvcpsgnsp 1, 2, 3
	xxland 1, 2, 3
	xxlandc 1, 2, 3
	xxlor 1, 2, 3
	xxlor 1, 2, 2
	xxlor 34, 35, 35
	xxlxor 1, 1, 1
	xxlxor 34, 2, 3
	xxlnor 1, 2, 3
	xxlorc 1, 2, 3
	xxlnand 1, 2, 3
	xxleqv 1, 2, 3
	xxmrghw 1, 2, 3
	xxmrglw 1, 2, 3
	xxpermdi 1, 2, 3, 0
	xxpermdi 1, 2, 3, 1
	xxpermdi 1, 2, 3, 2
	xxpermdi 1, 2, 2, 2
	xxpermdi 1, 2, 3, 3
	xxpermdi 1, 2, 2, 0
	xxpermdi 1, 2, 2, 3
	xxsldwi 1, 2, 3, 0
	xxsldwi 1, 2, 3, 3
	xxspltw 1, 2, 0
	xxspltw 33, 34, 3
	xxsel 1, 2, 3, 4
	xxsel 33, 34, 35, 36
	xscvdpuxws 1, 2
	xscvdpsxws 1, 2
	xscvdpuxds 1, 2
	xscvdpsxds 1, 2
	xscvuxddp 1, 2
	xscvsxddp 1, 2
	xscvdpsp 1, 2
	xscvdpspn 1, 2
	xscvspdp 1, 2
	xscvspdpn 1, 2
	xscvuxdsp 1, 2
	xscvsxdsp 1, 2
	xssqrtdp 1, 2
	xssqrtsp 1, 2
	xsabsdp 1, 2
	xsnabsdp 1, 2
	xsnegdp 1, 2
	xsrdpi 1, 2
	xsrdpiz 1, 2
	xsrdpip 1, 2
	xsrdpim 1, 2
	xsrdpic 1, 2
	xsredp 1, 2
	xsrsqrtedp 1, 2
	xsrsp 1, 2
	xvcvuxddp 1, 2
	xvcvsxddp 1, 2
	xvcvuxwdp 1, 2
	xvcvsxwdp 3, 34
	xvcvspuxws 1, 2
	xvcvspsxws 1, 2
	xvcvdpuxds 1, 2
	xvcvdpsxds 1, 2
	xvcvdpuxws 1, 2
	xvcvdpsxws 1, 2
	xvcvuxwsp 1, 2
	xvcvsxwsp 1, 2
	xvcvdpsp 1, 2
	xvcvspdp 1, 2
	xvsqrtdp 1, 2
	xvsqrtsp 1, 2
	xvabsdp 1, 2
	xvnegdp 1, 2
	xvabssp 1, 2
	xvnegsp 1, 2
	mflr 0
	stw 31, -4(1)
	lfd 1, 8(3)
	bl start
	bdnz start
	bt 2, start
	blr
	bctrl
	sc
	ptesync
	nop
