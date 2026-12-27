#include "../offsets.h"

const struct fw_entry fw_9_00 = {
    .version          = "9.00",
    .sig_va           = 0x1B9FD5D,
    .m2_absent        = 0x1F07EB1,
    .m2_conn_err      = 0x1F07EBB,
    .avail_ret        = 0x388588,
    .wait_entry       = 0x668597,
    .wait_cleanup     = 0x66861C,
    .jz_disp          = 0xCB,
    .wait_helper      = 0x667C80,
    .wait_result      = 0x667CAD,
    .wait_timo        = 0x667CC3,
    .wait_tval        = 0x667CC6,
    .helper_jz_disp   = 0x51,
    .helper_jnz_disp  = 0x1B,
};

const struct fw_entry fw_9_20 = {
    .version          = "9.20",
    .sig_va           = 0x1B9FAF2,
    .m2_absent        = 0x1F07EB1,
    .m2_conn_err      = 0x1F07EBB,
    .avail_ret        = 0x3882A8,
    .wait_entry       = 0x6682B7,
    .wait_cleanup     = 0x66833C,
    .jz_disp          = 0xCB,
    .wait_helper      = 0x6679A0,
    .wait_result      = 0x6679CD,
    .wait_timo        = 0x6679E3,
    .wait_tval        = 0x6679E6,
    .helper_jz_disp   = 0x51,
    .helper_jnz_disp  = 0x1B,
};

const struct fw_entry fw_9_40 = {
    .version          = "9.40",
    .sig_va           = 0x1BA0192,
    .m2_absent        = 0x1F07EB1,
    .m2_conn_err      = 0x1F07EBB,
    .avail_ret        = 0x388978,
    .wait_entry       = 0x668987,
    .wait_cleanup     = 0x668A0C,
    .jz_disp          = 0xCB,
    .wait_helper      = 0x668070,
    .wait_result      = 0x66809D,
    .wait_timo        = 0x6680B3,
    .wait_tval        = 0x6680B6,
    .helper_jz_disp   = 0x51,
    .helper_jnz_disp  = 0x1B,
};

const struct fw_entry fw_9_60 = {
    .version          = "9.60",
    .sig_va           = 0x1BA8B55,
    .m2_absent        = 0x1F13ED1,
    .m2_conn_err      = 0x1F13EDB,
    .avail_ret        = 0x3889E8,
    .wait_entry       = 0x6689F7,
    .wait_cleanup     = 0x668A7C,
    .jz_disp          = 0xCB,
    .wait_helper      = 0x6680E0,
    .wait_result      = 0x66810D,
    .wait_timo        = 0x668123,
    .wait_tval        = 0x668126,
    .helper_jz_disp   = 0x51,
    .helper_jnz_disp  = 0x1B,
};
