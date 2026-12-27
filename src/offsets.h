#ifndef OFFSETS_H
#define OFFSETS_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

struct fw_entry {
    const char *version;
    uint64_t sig_va;

    /* .bss flags */
    uint64_t m2_absent;
    uint64_t m2_conn_err;

    /* M2GetAvailability return patch (MOV EAX,EBX -> XOR EAX,EAX) */
    uint64_t avail_ret;

    /* WaitForM2StorageMounted entry patch */
    uint64_t wait_entry;
    uint64_t wait_cleanup;
    uint8_t  jz_disp;          /* 0xC5 on 7.x, 0xCB on 8.x+ */

    /* WaitForM2StorageMounted loop patch (11.x+ only) */
    uint64_t wait_loop;

    /* WaitForM2StorageMounted helper patches */
    uint64_t wait_helper;
    uint64_t wait_result;
    uint64_t wait_timo;
    uint64_t wait_tval;
    uint8_t  helper_jz_disp;   /* 0x3E on 8.x, 0x51 on 9.x+ */
    uint8_t  helper_jnz_disp;  /* 0x1F on 8.x, 0x1B on 9.x+ */

    /* DialogManager.CloseAndClearAllMenus offset in SystemModalDialog module */
    uint64_t smd_close;
};

extern const struct fw_entry * const fw_entries[];
extern const size_t fw_entries_count;

const struct fw_entry *detect_firmware(pid_t pid, uintptr_t mb);

#endif
