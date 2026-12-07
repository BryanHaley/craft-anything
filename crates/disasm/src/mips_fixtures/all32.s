# Every class of MIPS32 (Release 2) instruction the decoder reads, our own, for comparison
# with LLVM's disassembler. Assembled big- and little-endian; see mips_tests.rs.
        .set noreorder
        .set noat
        .text
start:
        # Arithmetic and logic, registers and immediates.
        add     $2, $3, $4
        addu    $5, $6, $7
        addu    $8, $9, $0
        addu    $8, $0, $9
        sub     $10, $11, $12
        subu    $13, $14, $15
        subu    $16, $0, $17
        sub     $16, $0, $17
        and     $18, $19, $20
        or      $21, $22, $23
        or      $21, $22, $0
        or      $21, $0, $22
        xor     $24, $25, $26
        nor     $27, $28, $29
        nor     $30, $31, $0
        slt     $2, $3, $4
        sltu    $2, $3, $4
        sltu    $2, $0, $4
        addi    $4, $5, -1
        addiu   $sp, $sp, -32
        addiu   $4, $0, 100
        addiu   $4, $5, 0
        slti    $4, $5, 7
        sltiu   $4, $5, 1
        andi    $4, $5, 0xff00
        ori     $4, $5, 0x8000
        ori     $4, $0, 0x1234
        xori    $4, $5, 0xffff
        lui     $4, 0x8001
        lui     $1, 0
        # Shifts.
        sll     $2, $3, 4
        srl     $2, $3, 31
        sra     $2, $3, 1
        sllv    $2, $3, $4
        srlv    $2, $3, $4
        srav    $2, $3, $4
        rotr    $2, $3, 8
        rotrv   $2, $3, $4
        nop
        ssnop
        ehb
        sll     $0, $0, 7
        # Multiply and divide.
        mult    $4, $5
        multu   $4, $5
        div     $0, $4, $5
        divu    $0, $4, $5
        mfhi    $2
        mflo    $3
        mthi    $6
        mtlo    $7
        madd    $4, $5
        maddu   $4, $5
        msub    $4, $5
        msubu   $4, $5
        mul     $2, $4, $5
        clz     $2, $4
        clo     $2, $4
        # Conditional moves (MIPS IV / MIPS32).
        movz    $2, $3, $4
        movn    $2, $3, $4
        movf    $2, $3, $fcc0
        movt    $2, $3, $fcc5
        # Loads and stores.
        lb      $2, -1($4)
        lbu     $2, 0($4)
        lh      $2, 2($4)
        lhu     $2, -32768($4)
        lw      $2, 32767($sp)
        lwl     $2, 3($4)
        lwr     $2, 0($4)
        sb      $2, 1($4)
        sh      $2, 2($4)
        sw      $ra, 28($sp)
        sw      $0, 4($gp)
        swl     $2, 3($4)
        swr     $2, 0($4)
        ll      $2, 0($4)
        sc      $2, 0($4)
        lw      $2, 16($0)
        cache   0x14, 0($4)
        pref    5, 64($4)
        sync
        sync    4
        synci   8($4)
        # Branches and jumps (the target is the label, a delay slot follows each).
1:      beq     $4, $5, 1b
        nop
        beq     $0, $0, 1b
        nop
        beq     $4, $0, 2f
        nop
        beq     $0, $4, 2f
        nop
        bne     $4, $5, 2f
        nop
        bne     $4, $0, 2f
        nop
        blez    $4, 2f
        nop
        bgtz    $4, 2f
        nop
        bltz    $4, 2f
        nop
        bgez    $4, 2f
        nop
        bltzal  $4, 2f
        nop
        bgezal  $4, 2f
        nop
        bgezal  $0, 2f
        nop
        bltzal  $0, 2f
        nop
        beql    $4, $5, 2f
        nop
        beql    $0, $0, 2f
        nop
        bnel    $4, $0, 2f
        nop
        blezl   $4, 2f
        nop
        bgtzl   $4, 2f
        nop
        bltzl   $4, 2f
        nop
        bgezl   $4, 2f
        nop
        bltzall $4, 2f
        nop
        bgezall $4, 2f
        nop
2:      j       0x0123458
        nop
        jal     0x0ffffffc
        nop
        jr      $ra
        nop
        jr      $25
        nop
        jalr    $25
        nop
        jalr    $2, $25
        nop
        jalr    $0, $25
        nop
        jr.hb   $4
        nop
        jalr.hb $4
        nop
        # Traps and exceptions.
        syscall
        syscall 0x12345
        break
        break   7
        break   7, 3
        sdbbp
        sdbbp   0x40
        teq     $4, $5
        teq     $4, $5, 0x3ff
        tne     $4, $5
        tge     $4, $5
        tgeu    $4, $5
        tlt     $4, $5
        tltu    $4, $5
        teqi    $4, -5
        tnei    $4, 5
        tgei    $4, 5
        tgeiu   $4, 5
        tlti    $4, 5
        tltiu   $4, 5
        # Coprocessor 0.
        mfc0    $2, $12, 0
        mtc0    $2, $12, 0
        mfc0    $2, $16, 1
        mtc0    $3, $14, 2
        tlbr
        tlbwi
        tlbwr
        tlbp
        eret
        deret
        wait
        di
        di      $4
        ei
        ei      $4
        # The FPU.
        lwc1    $f0, 4($sp)
        swc1    $f2, -8($4)
        ldc1    $f4, 8($sp)
        sdc1    $f6, 16($sp)
        lwxc1   $f0, $4($5)
        ldxc1   $f2, $4($5)
        swxc1   $f0, $4($5)
        sdxc1   $f2, $4($5)
        luxc1   $f2, $4($5)
        suxc1   $f2, $4($5)
        mfc1    $2, $f0
        mtc1    $2, $f1
        mfhc1   $2, $f2
        mthc1   $2, $f2
        cfc1    $2, $31
        ctc1    $2, $31
        add.s   $f0, $f2, $f4
        add.d   $f0, $f2, $f4
        sub.s   $f0, $f2, $f4
        sub.d   $f0, $f2, $f4
        mul.s   $f0, $f2, $f4
        mul.d   $f0, $f2, $f4
        div.s   $f0, $f2, $f4
        div.d   $f0, $f2, $f4
        sqrt.s  $f0, $f2
        sqrt.d  $f0, $f2
        abs.s   $f0, $f2
        abs.d   $f0, $f2
        mov.s   $f0, $f2
        mov.d   $f0, $f2
        neg.s   $f0, $f2
        neg.d   $f0, $f2
        round.w.s $f0, $f2
        round.w.d $f0, $f2
        trunc.w.s $f0, $f2
        trunc.w.d $f0, $f2
        ceil.w.s $f0, $f2
        ceil.w.d $f0, $f2
        floor.w.s $f0, $f2
        floor.w.d $f0, $f2
        cvt.s.d $f0, $f2
        cvt.s.w $f0, $f2
        cvt.d.s $f0, $f2
        cvt.d.w $f0, $f2
        cvt.w.s $f0, $f2
        cvt.w.d $f0, $f2
        recip.s $f0, $f2
        rsqrt.d $f0, $f2
        movf.s  $f0, $f2, $fcc0
        movt.d  $f0, $f2, $fcc3
        movz.s  $f0, $f2, $4
        movn.d  $f0, $f2, $4
        madd.s  $f0, $f2, $f4, $f6
        madd.d  $f0, $f2, $f4, $f6
        msub.s  $f0, $f2, $f4, $f6
        nmadd.d $f0, $f2, $f4, $f6
        nmsub.s $f0, $f2, $f4, $f6
        c.f.s   $f0, $f2
        c.un.s  $f0, $f2
        c.eq.s  $f0, $f2
        c.ueq.d $f0, $f2
        c.olt.s $f0, $f2
        c.ult.d $f0, $f2
        c.ole.s $f0, $f2
        c.ule.d $f0, $f2
        c.sf.s  $f0, $f2
        c.ngle.d $f0, $f2
        c.seq.s $f0, $f2
        c.ngl.d $f0, $f2
        c.lt.s  $f0, $f2
        c.nge.d $f0, $f2
        c.le.s  $f0, $f2
        c.ngt.d $fcc7, $f0, $f2
        c.eq.s  $fcc1, $f0, $f2
3:      bc1f    3b
        nop
        bc1t    3b
        nop
        bc1fl   3b
        nop
        bc1tl   3b
        nop
        bc1t    $fcc4, 3b
        nop
        bc1fl   $fcc7, 3b
        nop
        # Coprocessor 2.
        mfc2    $2, $5
        mtc2    $2, $5
        lwc2    $3, 4($sp)
        swc2    $3, -4($4)
        ldc2    $3, 8($sp)
        sdc2    $3, 8($sp)
        # Release 2.
        ext     $2, $3, 4, 8
        ins     $2, $3, 4, 8
        wsbh    $2, $3
        seb     $2, $3
        seh     $2, $3
