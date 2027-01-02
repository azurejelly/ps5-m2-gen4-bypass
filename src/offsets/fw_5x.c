#include "../offsets.h"

static const uint8_t SIG_5_00[SC_SIG_LEN] = {
    'W', ':', '/', 'B', 'u', 'i', 'l', 'd',
    '/', 'J', '0', '1', '9', '7', '7', '0'
};

const struct fw_entry fw_5_00 = {
    .version        = "5.00",
    .sig            = SIG_5_00,
    .sig_va         = 0x1CB07F3,
    .avail_ret      = 0x305C78,
    .wait_entry     = 0x515F76,
    .wait_cleanup   = 0x515FF7,
    .jz_disp        = 0xC5,
    .cap_check        = 0x300559,
    .smd_close      = 0x3670,
    .smd_accessor   = 0x65DE0,
};

static const uint8_t SIG_5_02[SC_SIG_LEN] = {
    'W', ':', '/', 'B', 'u', 'i', 'l', 'd',
    '/', 'J', '0', '2', '0', '1', '4', '1'
};

const struct fw_entry fw_5_02 = {
    .version        = "5.02",
    .sig            = SIG_5_02,
    .sig_va         = 0x1CB07F3,
    .avail_ret      = 0x305C78,
    .wait_entry     = 0x515F66,
    .wait_cleanup   = 0x515FE7,
    .jz_disp        = 0xC5,
    .cap_check        = 0x300559,
    .smd_close      = 0x3670,
    .smd_accessor   = 0x65DE0,
};

static const uint8_t SIG_5_10[SC_SIG_LEN] = {
    'W', ':', '/', 'B', 'u', 'i', 'l', 'd',
    '/', 'J', '0', '2', '0', '6', '5', '9'
};

const struct fw_entry fw_5_10 = {
    .version        = "5.10",
    .sig            = SIG_5_10,
    .sig_va         = 0x1CB4803,
    .avail_ret      = 0x306B48,
    .wait_entry     = 0x518A36,
    .wait_cleanup   = 0x518AB7,
    .jz_disp        = 0xC5,
    .cap_check        = 0x301429,
    .smd_close      = 0x3670,
    .smd_accessor   = 0x65DE0,
};

static const uint8_t SIG_5_50[SC_SIG_LEN] = {
    'W', ':', '/', 'B', 'u', 'i', 'l', 'd',
    '/', 'J', '0', '2', '1', '5', '9', '3'
};

const struct fw_entry fw_5_50 = {
    .version        = "5.50",
    .sig            = SIG_5_50,
    .sig_va         = 0x1CB98E3,
    .avail_ret      = 0x306B48,
    .wait_entry     = 0x518A36,
    .wait_cleanup   = 0x518AB7,
    .jz_disp        = 0xC5,
    .cap_check        = 0x301429,
    .smd_close      = 0x3670,
    .smd_accessor   = 0x65DE0,
};
