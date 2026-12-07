# MIPS I, as the PlayStation's R3000 runs it (little-endian), our own, for comparison with
# LLVM's disassembler; see mips_tests.rs.
        .set noreorder
        .set noat
        .text
start:
        lui     $gp, 0x8001
        addiu   $gp, $gp, -0x7ff0
        addiu   $sp, $sp, -24
        sw      $ra, 20($sp)
        sw      $s0, 16($sp)
        move    $s0, $a0
        lui     $a0, 0x8002
        jal     0x80010100
        addiu   $a0, $a0, 0x1234
        lw      $v0, -0x7ff0($gp)
        lbu     $t0, 0($s0)
        lh      $t1, 2($s0)
        lwl     $t2, 3($s0)
        lwr     $t2, 0($s0)
        swl     $t2, 7($s0)
        swr     $t2, 4($s0)
        sb      $t0, 1($s0)
        sh      $t1, 6($s0)
        mult    $t0, $t1
        mflo    $v0
        div     $zero, $t0, $t1
        mfhi    $v1
        sltiu   $t3, $v0, 10
        beq     $t3, $zero, 1f
        sll     $t4, $v0, 2
        lui     $at, 0x8003
        addu    $at, $at, $t4
        lw      $t4, 0x10($at)
        jr      $t4
        nop
1:      bne     $v0, $v1, 1b
        subu    $v0, $v0, $v1
        blez    $v0, 2f
        nor     $v1, $v0, $zero
        bgez    $v1, 2f
        xor     $v1, $v1, $v0
2:      mfc0    $k0, $12
        mtc0    $k1, $12
        mfc2    $t0, $9
        mtc2    $t0, $9
        lwc2    $1, 0($t0)
        swc2    $1, 4($t0)
        syscall
        break   0x3ff
        lw      $s0, 16($sp)
        lw      $ra, 20($sp)
        jr      $ra
        addiu   $sp, $sp, 24
