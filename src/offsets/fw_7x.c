#include "../offsets.h"

const struct fw_entry fw_7_00 = {
    .version        = "7.00",
    .sig            = SIG_DDD,
    .sig_va         = 0x1B09431,
    .avail_ret      = 0x34F398,
    .wait_entry     = 0x6018C6,
    .wait_cleanup   = 0x601947,
    .jz_disp        = 0xC5,
    .wait_loop        = 0x6019fd,
    .loop_jnz_disp    = 0x38,
    .loop_jmp_disp    = 0x5,
    .cap_check        = 0x349fa5,
    .smd_close      = 0x38B0,
    .smd_accessor   = 0x7E430,
};

const struct fw_entry fw_7_01 = {
    .version        = "7.01",
    .sig            = SIG_DDD,
    .sig_va         = 0x1B09941,
    .avail_ret      = 0x34F398,
    .wait_entry     = 0x6018C6,
    .wait_cleanup   = 0x601947,
    .jz_disp        = 0xC5,
    .wait_loop        = 0x6019fd,
    .loop_jnz_disp    = 0x38,
    .loop_jmp_disp    = 0x5,
    .cap_check        = 0x349fa5,
    .smd_close      = 0x38B0,
    .smd_accessor   = 0x7E430,
};

const struct fw_entry fw_7_20 = {
    .version        = "7.20",
    .sig            = SIG_DDD,
    .sig_va         = 0x1B09215,
    .avail_ret      = 0x34F3B8,
    .wait_entry     = 0x6018E6,
    .wait_cleanup   = 0x601967,
    .jz_disp        = 0xC5,
    .wait_loop        = 0x601a1d,
    .loop_jnz_disp    = 0x38,
    .loop_jmp_disp    = 0x5,
    .cap_check        = 0x349fc5,
    .smd_close      = 0x38B0,
    .smd_accessor   = 0x7E430,
};

const struct fw_entry fw_7_40 = {
    .version        = "7.40",
    .sig            = SIG_DDD,
    .sig_va         = 0x1B15FFC,
    .avail_ret      = 0x353788,
    .wait_entry     = 0x6063D6,
    .wait_cleanup   = 0x606457,
    .jz_disp        = 0xC5,
    .wait_loop        = 0x60650d,
    .loop_jnz_disp    = 0x38,
    .loop_jmp_disp    = 0x5,
    .cap_check        = 0x34e395,
    .smd_close      = 0x7E730,
    .smd_accessor   = 0xC50,
};

const struct fw_entry fw_7_60 = {
    .version        = "7.60",
    .sig            = SIG_DDD,
    .sig_va         = 0x1B1A3A7,
    .avail_ret      = 0x353788,
    .wait_entry     = 0x6063D6,
    .wait_cleanup   = 0x606457,
    .jz_disp        = 0xC5,
    .wait_loop        = 0x60650d,
    .loop_jnz_disp    = 0x38,
    .loop_jmp_disp    = 0x5,
    .cap_check        = 0x34e395,
    .smd_close      = 0x7E730,
    .smd_accessor   = 0xC50,
};

const struct fw_entry fw_7_61 = {
    .version        = "7.61",
    .sig            = SIG_DDD,
    .sig_va         = 0x1B1A703,
    .avail_ret      = 0x353788,
    .wait_entry     = 0x6063D6,
    .wait_cleanup   = 0x606457,
    .jz_disp        = 0xC5,
    .wait_loop        = 0x60650d,
    .loop_jnz_disp    = 0x38,
    .loop_jmp_disp    = 0x5,
    .cap_check        = 0x34e395,
    .smd_close      = 0x7E730,
    .smd_accessor   = 0xC50,
};
