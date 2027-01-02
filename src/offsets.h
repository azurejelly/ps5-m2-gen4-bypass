#ifndef OFFSETS_H
#define OFFSETS_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define SC_SIG_LEN 16

struct fw_entry {
    const char *version;
    const uint8_t *sig;
    uint64_t sig_va;

    /* M2GetAvailability return patch (MOV EAX,EBX -> XOR EAX,EAX) */
    uint64_t avail_ret;

    /* WaitForM2StorageMounted entry patch */
    uint64_t wait_entry;
    uint64_t wait_cleanup;
    uint8_t  jz_disp;          /* 0xC5 on 7.x, 0xCB on 8.x+ */

    /* WaitForM2StorageMounted loop patch */
    uint64_t wait_loop;
    uint8_t  loop_jnz_disp;    /* displacement of the JNZ at wait_loop */
    uint8_t  loop_jmp_disp;    /* displacement for the JMP patch (0x06 on 8.x+, 0x05 on 7.x) */

    /* WaitForM2StorageMounted helper patches */
    uint64_t wait_helper;
    uint64_t wait_result;
    uint64_t wait_timo;
    uint64_t wait_tval;
    uint8_t  helper_jz_disp;   /* 0x3E on 8.x, 0x51 on 9.x+ */
    uint8_t  helper_jnz_disp;  /* 0x1F on 8.x, 0x1B on 9.x+ */

    /* checkFormattedDeviceCapability linkType check bypass
     * RVA of the CMP R12D,4; JZ (10-byte sequence) that rejects Gen3 M.2 */
    uint64_t cap_check;

    /* DialogManager offsets in SystemModalDialog module */
    uint64_t smd_close;
    uint64_t smd_accessor;
};

extern const uint8_t SIG_DDD[SC_SIG_LEN];

extern const struct fw_entry * const fw_entries[];
extern const size_t fw_entries_count;

const struct fw_entry *detect_firmware(pid_t pid, uintptr_t mb);

#endif
