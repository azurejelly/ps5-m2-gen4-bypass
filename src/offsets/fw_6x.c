#include "../offsets.h"

static const uint8_t SIG_6_00[SC_SIG_LEN] = {
    'W', ':', '/', 'B', 'u', 'i', 'l', 'd',
    '/', 'J', '0', '2', '2', '4', '8', '1'
};

const struct fw_entry fw_6_00 = {
    .version        = "6.00",
    .sig            = SIG_6_00,
    .sig_va         = 0x1D7683A,
    .avail_ret      = 0x32B908,
    .wait_entry     = 0x54D6A6,
    .wait_cleanup   = 0x54D727,
    .jz_disp        = 0xC5,
    .cap_check      = 0x3263C5,
    .smd_close      = 0x3960,
    .smd_accessor   = 0x7CC20,
};

static const uint8_t SIG_6_02[SC_SIG_LEN] = {
    'W', ':', '/', 'B', 'u', 'i', 'l', 'd',
    '/', 'J', '0', '2', '3', '0', '2', '9'
};

const struct fw_entry fw_6_02 = {
    .version        = "6.02",
    .sig            = SIG_6_02,
    .sig_va         = 0x1D7684A,
    .avail_ret      = 0x32B908,
    .wait_entry     = 0x54D6A6,
    .wait_cleanup   = 0x54D727,
    .jz_disp        = 0xC5,
    .cap_check      = 0x3263C5,
    .smd_close      = 0x3960,
    .smd_accessor   = 0x7CC20,
};

static const uint8_t SIG_6_50[SC_SIG_LEN] = {
    'W', ':', '/', 'B', 'u', 'i', 'l', 'd',
    '/', 'J', '0', '2', '4', '6', '6', '8'
};

const struct fw_entry fw_6_50 = {
    .version        = "6.50",
    .sig            = SIG_6_50,
    .sig_va         = 0x1D7684A,
    .avail_ret      = 0x32B978,
    .wait_entry     = 0x54D716,
    .wait_cleanup   = 0x54D797,
    .jz_disp        = 0xC5,
    .cap_check        = 0x326435,
    .smd_close      = 0x3960,
    .smd_accessor   = 0x7CC20,
};
