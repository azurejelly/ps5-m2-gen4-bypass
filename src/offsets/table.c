#include "../offsets.h"

#include <string.h>
#include <ps5/kernel.h>

#define SC_SIG_LEN 16

static const uint8_t expected_sig[SC_SIG_LEN] = {
    '[', 'D', 'D', 'D', ']', ' ', 'T', 'h',
    'e', ' ', 'D', 'D', 'D', ' ', 's', 'h'
};

/* 7.x */
extern const struct fw_entry fw_7_00;
extern const struct fw_entry fw_7_01;
extern const struct fw_entry fw_7_20;
extern const struct fw_entry fw_7_40;
extern const struct fw_entry fw_7_60;
extern const struct fw_entry fw_7_61;

/* 8.x */
extern const struct fw_entry fw_8_00;
extern const struct fw_entry fw_8_20;
extern const struct fw_entry fw_8_40;
extern const struct fw_entry fw_8_60;

/* 9.x */
extern const struct fw_entry fw_9_00;
extern const struct fw_entry fw_9_20;
extern const struct fw_entry fw_9_40;
extern const struct fw_entry fw_9_60;

/* 10.x */
extern const struct fw_entry fw_10_00;
extern const struct fw_entry fw_10_01;
extern const struct fw_entry fw_10_20;
extern const struct fw_entry fw_10_40;
extern const struct fw_entry fw_10_60;

/* 11.x */
extern const struct fw_entry fw_11_00;
extern const struct fw_entry fw_11_20;
extern const struct fw_entry fw_11_40;
extern const struct fw_entry fw_11_60;

/* 12.x */
extern const struct fw_entry fw_12_00;
extern const struct fw_entry fw_12_02;
extern const struct fw_entry fw_12_20;
extern const struct fw_entry fw_12_40;
extern const struct fw_entry fw_12_60;
extern const struct fw_entry fw_12_70;

/* 13.x */
extern const struct fw_entry fw_13_00;
extern const struct fw_entry fw_13_20;
extern const struct fw_entry fw_13_40;
extern const struct fw_entry fw_13_42;
extern const struct fw_entry fw_13_60;

const struct fw_entry * const fw_entries[] = {
    &fw_7_00,  &fw_7_01,  &fw_7_20,  &fw_7_40,  &fw_7_60,  &fw_7_61,
    &fw_8_00,  &fw_8_20,  &fw_8_40,  &fw_8_60,
    &fw_9_00,  &fw_9_20,  &fw_9_40,  &fw_9_60,
    &fw_10_00, &fw_10_01, &fw_10_20, &fw_10_40, &fw_10_60,
    &fw_11_00, &fw_11_20, &fw_11_40, &fw_11_60,
    &fw_12_00, &fw_12_02, &fw_12_20, &fw_12_40, &fw_12_60, &fw_12_70,
    &fw_13_00, &fw_13_20, &fw_13_40, &fw_13_42, &fw_13_60,
};

const size_t fw_entries_count = sizeof(fw_entries) / sizeof(fw_entries[0]);

const struct fw_entry *
detect_firmware(pid_t pid, uintptr_t mb)
{
    for (size_t i = 0; i < fw_entries_count; i++) {
        const struct fw_entry *fw = fw_entries[i];
        uint8_t sig[SC_SIG_LEN];
        memset(sig, 0, sizeof(sig));
        if (kernel_proc_copyout(pid, (intptr_t)(mb + fw->sig_va),
                                sig, sizeof(sig)) != 0)
            continue;
        if (memcmp(sig, expected_sig, SC_SIG_LEN) == 0)
            return fw;
    }
    return NULL;
}
