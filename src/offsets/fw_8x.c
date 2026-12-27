#include "../offsets.h"

const struct fw_entry fw_8_00 = {
    .version          = "8.00",
    .sig_va           = 0x1B81210,
    .m2_absent        = 0x1E324BF,
    .m2_conn_err      = 0x1E324C9,
    .avail_ret        = 0x36B088,
    .wait_entry       = 0x62C8E7,
    .wait_cleanup     = 0x62C96C,
    .jz_disp          = 0xCB,
    .wait_helper      = 0x62BFDA,
    .wait_result      = 0x62C007,
    .wait_timo        = 0x62C01E,
    .wait_tval        = 0x62C021,
    .helper_jz_disp   = 0x3E,
    .helper_jnz_disp  = 0x1F,
};

const struct fw_entry fw_8_20 = {
    .version          = "8.20",
    .sig_va           = 0x1B8EFD9,
    .m2_absent        = 0x1E3E4BF,
    .m2_conn_err      = 0x1E3E4C9,
    .avail_ret        = 0x36BB18,
    .wait_entry       = 0x62DAD7,
    .wait_cleanup     = 0x62DB5C,
    .jz_disp          = 0xCB,
};

const struct fw_entry fw_8_40 = {
    .version          = "8.40",
    .sig_va           = 0x1B8E90E,
    .m2_absent        = 0x1E3E4BF,
    .m2_conn_err      = 0x1E3E4C9,
    .avail_ret        = 0x36BB18,
    .wait_entry       = 0x62DAD7,
    .wait_cleanup     = 0x62DB5C,
    .jz_disp          = 0xCB,
};

const struct fw_entry fw_8_60 = {
    .version          = "8.60",
    .sig_va           = 0x1B92E52,
    .m2_absent        = 0x1E424BF,
    .m2_conn_err      = 0x1E424C9,
    .avail_ret        = 0x36B8F8,
    .wait_entry       = 0x62D967,
    .wait_cleanup     = 0x62D9EC,
    .jz_disp          = 0xCB,
};
