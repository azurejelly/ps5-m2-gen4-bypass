#include "../offsets.h"

const struct fw_entry fw_7_00 = {
    .version        = "7.00",
    .sig_va         = 0x1B09431,
    .m2_absent      = 0x1DAA18F,
    .m2_conn_err    = 0x1DAA199,
    .avail_ret      = 0x34F398,
    .wait_entry     = 0x6018C6,
    .wait_cleanup   = 0x601947,
    .jz_disp        = 0xC5,
};

const struct fw_entry fw_7_01 = {
    .version        = "7.01",
    .sig_va         = 0x1B09941,
    .m2_absent      = 0x1DAA18F,
    .m2_conn_err    = 0x1DAA199,
    .avail_ret      = 0x34F398,
    .wait_entry     = 0x6018C6,
    .wait_cleanup   = 0x601947,
    .jz_disp        = 0xC5,
};

const struct fw_entry fw_7_20 = {
    .version        = "7.20",
    .sig_va         = 0x1B09215,
    .m2_absent      = 0x1DAA18F,
    .m2_conn_err    = 0x1DAA199,
    .avail_ret      = 0x34F3B8,
    .wait_entry     = 0x6018E6,
    .wait_cleanup   = 0x601967,
    .jz_disp        = 0xC5,
};

const struct fw_entry fw_7_40 = {
    .version        = "7.40",
    .sig_va         = 0x1B15FFC,
    .m2_absent      = 0x1DB618F,
    .m2_conn_err    = 0x1DB6199,
    .avail_ret      = 0x353788,
    .wait_entry     = 0x6063D6,
    .wait_cleanup   = 0x606457,
    .jz_disp        = 0xC5,
};

const struct fw_entry fw_7_60 = {
    .version        = "7.60",
    .sig_va         = 0x1B1A3A7,
    .m2_absent      = 0x1DBA18F,
    .m2_conn_err    = 0x1DBA199,
    .avail_ret      = 0x353788,
    .wait_entry     = 0x6063D6,
    .wait_cleanup   = 0x606457,
    .jz_disp        = 0xC5,
};

const struct fw_entry fw_7_61 = {
    .version        = "7.61",
    .sig_va         = 0x1B1A703,
    .m2_absent      = 0x1DBA18F,
    .m2_conn_err    = 0x1DBA199,
    .avail_ret      = 0x353788,
    .wait_entry     = 0x6063D6,
    .wait_cleanup   = 0x606457,
    .jz_disp        = 0xC5,
};
