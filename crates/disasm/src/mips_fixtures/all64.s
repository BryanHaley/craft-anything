# The 64-bit instructions (MIPS III and IV, and MIPS64 Release 2), our own, for comparison with
# LLVM's disassembler. Assembled big- and little-endian; see mips_tests.rs. Registers are named
# by the n64 convention (`$8` is `a4`).
        .set noreorder
        .set noat
        .text
start:
        dadd    $2, $3, $4
        daddu   $2, $3, $4
        daddu   $2, $3, $0
        dsub    $2, $3, $4
        dsubu   $2, $3, $4
        dsubu   $2, $0, $4
        dsub    $2, $0, $4
        daddi   $2, $3, -8
        daddiu  $sp, $sp, -64
        daddiu  $2, $0, 1
        dsll    $2, $3, 4
        dsrl    $2, $3, 4
        dsra    $2, $3, 4
        dsll32  $2, $3, 0
        dsrl32  $2, $3, 31
        dsra32  $2, $3, 1
        dsllv   $2, $3, $4
        dsrlv   $2, $3, $4
        dsrav   $2, $3, $4
        drotr   $2, $3, 4
        drotr32 $2, $3, 4
        drotrv  $2, $3, $4
        dmult   $4, $5
        dmultu  $4, $5
        ddiv    $0, $4, $5
        ddivu   $0, $4, $5
        dclz    $2, $4
        dclo    $2, $4
        ld      $2, 8($sp)
        sd      $ra, 56($sp)
        sd      $0, 0($4)
        lwu     $2, 4($4)
        ldl     $2, 7($4)
        ldr     $2, 0($4)
        sdl     $2, 7($4)
        sdr     $2, 0($4)
        lld     $2, 0($4)
        scd     $2, 0($4)
        dmfc0   $2, $14, 0
        dmtc0   $2, $14, 0
        dmfc1   $2, $f4
        dmtc1   $2, $f4
        dmfc2   $2, $3
        dmtc2   $2, $3
        cvt.l.s $f0, $f2
        cvt.l.d $f0, $f2
        cvt.s.l $f0, $f2
        cvt.d.l $f0, $f2
        round.l.s $f0, $f2
        trunc.l.d $f0, $f2
        ceil.l.s $f0, $f2
        floor.l.d $f0, $f2
        dext    $2, $3, 4, 8
        dextm   $2, $3, 4, 40
        dextu   $2, $3, 36, 8
        dins    $2, $3, 4, 8
        dinsm   $2, $3, 4, 40
        dinsu   $2, $3, 36, 8
        dsbh    $2, $3
        dshd    $2, $3
        # The n64 argument and temporary registers.
        or      $8, $9, $10
        or      $11, $12, $13
        or      $14, $15, $24
        lui     $at, 0x1234
        ori     $at, $at, 0x5678
        dsll    $at, $at, 16
        jalr    $25
        move    $a4, $a0
        beql    $8, $11, start
        nop
        bc1tl   start
        nop
        jr      $ra
        nop
