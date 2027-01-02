#include <errno.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#include <ps5/kernel.h>

#include "offsets.h"

#define PTRACE_AUTHID 0x4800000000010003ULL
#define SC_ENTRY_OFF  0x80ULL

#define SMD_MODULE   "Sce.Vsh.ShellUI.SystemModalDialog.dll.sprx"

static int find_proc_pid(const char *name, pid_t *out)
{
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0 };
    size_t size = 0;

    if (sysctl(mib, 4, NULL, &size, NULL, 0) != 0 ||
        size == 0 ||
        size > (16u << 20)) {
        return -1;
    }

    char *buf = malloc(size);
    if (!buf) {
        return -1;
    }

    if (sysctl(mib, 4, buf, &size, NULL, 0) != 0) {
        free(buf);
        return -1;
    }

    pid_t found = -1;
    size_t off = 0;

    while (off + sizeof(struct kinfo_proc) <= size) {
        struct kinfo_proc *p = (struct kinfo_proc *)(void *)(buf + off);
        size_t rec = p->ki_structsize > 0
            ? (size_t)p->ki_structsize
            : 0;

        if (rec < offsetof(struct kinfo_proc, ki_comm) + sizeof(p->ki_comm) ||
            rec > size - off) {
            break;
        }

        off += rec;

        if (p->ki_pid > 0 &&
            strncmp(p->ki_comm, name, sizeof(p->ki_comm)) == 0) {
            if (found != -1) {
                free(buf);
                return -2;
            }

            found = p->ki_pid;
        }
    }

    free(buf);

    if (found == -1) {
        return -1;
    }

    *out = found;
    return 0;
}


static int priv_ptrace(int req, pid_t pid, caddr_t addr, int data)
{
    pid_t self = getpid();
    uint64_t old = kernel_get_ucred_authid(self);

    if (!old || kernel_set_ucred_authid(self, PTRACE_AUTHID) != 0) {
        return -1;
    }

    int ret = (int)__syscall(SYS_ptrace, req, pid, addr, data);
    int saved_errno = errno;
    int restore = kernel_set_ucred_authid(self, old);

    errno = saved_errno;
    return restore == 0 ? ret : -1;
}


static intptr_t find_cc_pad(pid_t pid, uintptr_t base)
{
    uint8_t page[4096];

    for (uintptr_t off = 0x80000; off < 0x400000; off += sizeof(page)) {
        if (kernel_proc_copyout(pid, (intptr_t)(base + off),
                                page, sizeof(page))) {
            continue;
        }

        for (size_t i = 0; i + 8 <= sizeof(page); i++) {
            size_t j = 0;

            while (j < 8 && page[i + j] == 0xCC) {
                j++;
            }

            if (j == 8) {
                return (intptr_t)(base + off + i);
            }
        }
    }

    return 0;
}


static long pt_call(pid_t pid,
                    intptr_t trap,
                    const struct reg *saved,
                    intptr_t fn,
                    uint64_t a0,
                    uint64_t a1,
                    uint64_t a2,
                    uint64_t a3)
{
    struct reg call = *saved;
    uint64_t retaddr = (uint64_t)trap;

    call.r_rsp -= 2048;
    call.r_rsp &= ~0xFULL;
    call.r_rsp -= 8;

    struct ptrace_io_desc io = {
        .piod_op = PIOD_WRITE_D,
        .piod_offs = (void *)call.r_rsp,
        .piod_addr = &retaddr,
        .piod_len = sizeof(retaddr)
    };

    if (priv_ptrace(PT_IO, pid, (caddr_t)&io, 0) == -1) {
        return -100;
    }

    call.r_rip = fn;
    call.r_rdi = a0;
    call.r_rsi = a1;
    call.r_rdx = a2;
    call.r_rcx = a3;

    if (priv_ptrace(PT_SETREGS, pid, (caddr_t)&call, 0) == -1) {
        return -101;
    }

    for (int i = 0; i < 100; i++) {
        if (priv_ptrace(PT_CONTINUE, pid, (caddr_t)1, 0) == -1) {
            return -102;
        }

        int status = 0;
        if (waitpid(pid, &status, 0) < 0) {
            return -103;
        }

        if (!WIFSTOPPED(status)) {
            return -104;
        }

        struct reg result;
        if (priv_ptrace(PT_GETREGS, pid, (caddr_t)&result, 0) == -1) {
            return -105;
        }

        if (WSTOPSIG(status) == SIGTRAP &&
            ((uint64_t)result.r_rip == (uint64_t)trap ||
             (uint64_t)result.r_rip == (uint64_t)trap + 1)) {
            return (long)result.r_rax;
        }
    }

    return -106;
}


static int bypass_capability_check(pid_t pid, intptr_t base,
                                   const struct fw_entry *fw)
{
    if (fw->cap_check == 0) {
        puts("capability check patch: skipped (offset not available for this firmware)");
        return 0;
    }

    intptr_t addr = base + (intptr_t)fw->cap_check;

    /* Two encodings exist across firmware versions:
     *   8.x+: 41 83 FC 04 0F 84 xx xx xx xx  (CMP R12D,4; JZ — 10 bytes)
     *   5.x-7.x: 83 FB 04 0F 84 xx xx xx xx  (CMP EBX,4; JZ — 9 bytes)
     * Patch replaces the entire sequence with JMP + NOPs so the linkType
     * check is bypassed unconditionally — Gen3 drives are accepted.      */

    static const uint8_t cmp_r12d[4] = { 0x41, 0x83, 0xFC, 0x04 };
    static const uint8_t cmp_ebx[3]  = { 0x83, 0xFB, 0x04 };

    uint8_t current[10];
    for (size_t i = 0; i < sizeof(current); i++)
        current[i] = (uint8_t)kernel_proc_getchar(pid, addr + (intptr_t)i);

    size_t cmp_len;
    if (memcmp(current, cmp_r12d, sizeof(cmp_r12d)) == 0 &&
        current[4] == 0x0F && current[5] == 0x84) {
        cmp_len = 4;
    } else if (memcmp(current, cmp_ebx, sizeof(cmp_ebx)) == 0 &&
               current[3] == 0x0F && current[4] == 0x84) {
        cmp_len = 3;
    } else {
        printf("capability check: unexpected bytes at 0x%lx: "
               "%02x %02x %02x %02x %02x %02x\n",
               (unsigned long)addr,
               current[0], current[1], current[2], current[3],
               current[4], current[5]);
        return -2;
    }

    size_t seq_len = cmp_len + 6;   /* CMP + JZ near */
    int32_t jz_disp;
    memcpy(&jz_disp, &current[cmp_len + 2], 4);
    uintptr_t jz_target = (fw->cap_check + cmp_len + 6) + (uintptr_t)jz_disp;
    int32_t jmp_disp = (int32_t)(jz_target - (fw->cap_check + 5));

    uint8_t patch[10];
    patch[0] = 0xE9;
    patch[1] = (uint8_t)(jmp_disp);
    patch[2] = (uint8_t)(jmp_disp >> 8);
    patch[3] = (uint8_t)(jmp_disp >> 16);
    patch[4] = (uint8_t)(jmp_disp >> 24);
    for (size_t i = 5; i < seq_len; i++)
        patch[i] = 0x90;

    for (size_t i = 0; i < seq_len; i++) {
        if (kernel_proc_setchar(pid, addr + (intptr_t)i, patch[i]) != 0) {
            printf("capability check patch failed at byte %zu\n", i);
            return -3;
        }
    }

    uint8_t verify[10];
    for (size_t i = 0; i < seq_len; i++)
        verify[i] = (uint8_t)kernel_proc_getchar(pid, addr + (intptr_t)i);

    if (memcmp(verify, patch, seq_len) != 0) {
        puts("capability check patch verify failed");
        return -4;
    }

    printf("M.2 capability check bypassed at 0x%lx (Gen3 linkType accepted)\n",
           (unsigned long)addr);
    return 0;
}


static int force_m2_not_connected(pid_t pid, intptr_t base,
                                  const struct fw_entry *fw)
{
    if (fw->avail_ret == 0) {
        puts("availability patch: skipped (offset not available for this firmware)");
        return 0;
    }

    intptr_t addr = base + (intptr_t)fw->avail_ret;

    uint8_t before[2] = {
        (uint8_t)kernel_proc_getchar(pid, addr),
        (uint8_t)kernel_proc_getchar(pid, addr + 1)
    };

    if (kernel_proc_setchar(pid, addr, 0x31) != 0 ||
        kernel_proc_setchar(pid, addr + 1, 0xC0) != 0) {
        printf("M.2 availability patch failed at 0x%lx\n",
               (unsigned long)addr);
        return -2;
    }

    uint8_t after[2] = {
        (uint8_t)kernel_proc_getchar(pid, addr),
        (uint8_t)kernel_proc_getchar(pid, addr + 1)
    };

    printf("M.2 availability getter: %02x %02x -> %02x %02x "
           "at 0x%lx (NOT_CONNECTED=0)\n",
           before[0],
           before[1],
           after[0],
           after[1],
           (unsigned long)addr);

    return (after[0] == 0x31 && after[1] == 0xC0) ? 0 : -3;
}


static int bypass_m2_storage_wait(pid_t pid, intptr_t base,
                                  const struct fw_entry *fw)
{
    if (fw->wait_entry == 0) {
        puts("storage wait patch: skipped (offset not available for this firmware)");
        return 0;
    }

    /* entry patch: JZ -> JMP to cleanup, computed from wait_cleanup */
    uint8_t entry_original[6] = {
        0x0F, 0x84, fw->jz_disp, 0x00, 0x00, 0x00
    };

    uint32_t jmp_disp = (uint32_t)(fw->wait_cleanup - (fw->wait_entry + 5));
    uint8_t entry_patch[6] = {
        0xE9,
        (uint8_t)(jmp_disp),
        (uint8_t)(jmp_disp >> 8),
        (uint8_t)(jmp_disp >> 16),
        (uint8_t)(jmp_disp >> 24),
        0x90
    };

    uint8_t loop_original[2] = { 0x75, fw->loop_jnz_disp };
    uint8_t loop_patch[2]   = { 0xEB, fw->loop_jmp_disp };

    uint8_t helper_entry_original[6] = {
        0x85, 0xF6, 0x74, fw->helper_jz_disp, 0x55, 0x48
    };
    static const uint8_t helper_entry_patch[] = {
        0xB8, 0x0B, 0x00, 0xA8, 0x81, 0xC3
    };

    uint8_t helper_result_original[2] = {
        0x75, fw->helper_jnz_disp
    };
    static const uint8_t helper_result_patch[] = { 0xEB, 0x16 };

    static const uint8_t helper_timeout_branch_original[] = { 0x72, 0xDB };
    static const uint8_t helper_timeout_branch_patch[]    = { 0x90, 0x90 };

    static const uint8_t helper_timeout_value_original[] = { 0x0A };
    static const uint8_t helper_timeout_value_patch[]    = { 0x0B };

    struct patch {
        uintptr_t rva;
        const uint8_t *original;
        const uint8_t *replacement;
        size_t length;
        uint8_t current[6];
        int done;
    } patches[6];
    int npatches = 0;

    patches[npatches++] = (struct patch){
        fw->wait_entry, entry_original, entry_patch,
        sizeof(entry_original), { 0 }, 0
    };

    if (fw->wait_loop) {
        patches[npatches++] = (struct patch){
            fw->wait_loop, loop_original, loop_patch,
            sizeof(loop_original), { 0 }, 0
        };
    }
    
    if (fw->wait_helper) {
        patches[npatches++] = (struct patch){
            fw->wait_helper, helper_entry_original, helper_entry_patch,
            sizeof(helper_entry_original), { 0 }, 0
        };

        patches[npatches++] = (struct patch){
            fw->wait_result, helper_result_original, helper_result_patch,
            sizeof(helper_result_original), { 0 }, 0
        };
        
        patches[npatches++] = (struct patch){
            fw->wait_timo, helper_timeout_branch_original,
            helper_timeout_branch_patch,
            sizeof(helper_timeout_branch_original), { 0 }, 0
        };
        
        patches[npatches++] = (struct patch){
            fw->wait_tval, helper_timeout_value_original,
            helper_timeout_value_patch,
            sizeof(helper_timeout_value_original), { 0 }, 0
        };
    }

    for (int p = 0; p < npatches; p++) {
        intptr_t addr = base + (intptr_t)patches[p].rva;

        for (size_t i = 0; i < patches[p].length; i++) {
            patches[p].current[i] = (uint8_t)kernel_proc_getchar(pid, addr + (intptr_t)i);
        }

        patches[p].done =
            memcmp(patches[p].current,
                   patches[p].replacement,
                   patches[p].length) == 0;

        if (!patches[p].done &&
            memcmp(patches[p].current,
                   patches[p].original,
                   patches[p].length) != 0) {
            printf("M.2 wait patch refused at 0x%lx: found ",
                   (unsigned long)addr);

            for (size_t i = 0; i < patches[p].length; i++) {
                printf("%02x%s",
                       patches[p].current[i],
                       i + 1 == patches[p].length ? "\n" : " ");
            }

            return -2;
        }
    }

    if (priv_ptrace(PT_ATTACH, pid, 0, 0) == -1) {
        perror("PT_ATTACH SceShellCore");
        return -3;
    }

    int status = 0;
    if (waitpid(pid, &status, 0) < 0 || !WIFSTOPPED(status)) {
        perror("waitpid SceShellCore");
        (void)priv_ptrace(PT_DETACH, pid, 0, 0);
        return -4;
    }

    int rc = 0;

    for (int p = 0; p < npatches && rc == 0; p++) {
        if (patches[p].done) {
            continue;
        }

        intptr_t addr = base + (intptr_t)patches[p].rva;

        for (size_t i = 0; i < patches[p].length; i++) {
            if (kernel_proc_setchar(pid,
                                    addr + (intptr_t)i,
                                    patches[p].replacement[i]) != 0) {
                rc = -5;
                break;
            }
        }
    }

    if (rc == 0) {
        for (int p = 0; p < npatches; p++) {
            intptr_t addr = base + (intptr_t)patches[p].rva;

            for (size_t i = 0; i < patches[p].length; i++) {
                patches[p].current[i] =
                    (uint8_t)kernel_proc_getchar(pid, addr + (intptr_t)i);
            }

            if (memcmp(patches[p].current,
                       patches[p].replacement,
                       patches[p].length) != 0) {
                rc = -6;
                break;
            }
        }
    }

    if (priv_ptrace(PT_DETACH, pid, 0, 0) == -1) {
        perror("PT_DETACH SceShellCore");
        return -7;
    }

    if (rc != 0) {
        printf("M.2 wait patch failed (%d)\n", rc);
        return rc;
    }

    printf("M.2 wait entry, active loop, and stamp poll now return "
           "ignored status at base 0x%lx\n",
           (unsigned long)base);

    return 0;
}


static int dismiss_dialog(pid_t pid, uint64_t smd_close, uint64_t smd_accessor)
{
    uint32_t handle = 0;

    if (kernel_dynlib_handle(pid, SMD_MODULE, &handle) != 0) {
        puts("module not found");
        return -1;
    }

    intptr_t module = kernel_dynlib_mapbase_addr(pid, handle);
    intptr_t process = kernel_dynlib_mapbase_addr(pid, 0);

    if (module <= 0 || process <= 0) {
        puts("module/process base lookup failed");
        return -2;
    }

    intptr_t trap = find_cc_pad(pid, (uintptr_t)process);
    if (!trap) {
        puts("INT3 return pad not found");
        return -3;
    }

    printf("SceShellUI pid=%d module=0x%lx trap=0x%lx\n",
           (int)pid,
           (unsigned long)module,
           (unsigned long)trap);

    if (priv_ptrace(PT_ATTACH, pid, 0, 0) == -1) {
        perror("PT_ATTACH");
        return -4;
    }

    int result = -5;
    int status = 0;

    if (waitpid(pid, &status, 0) < 0 || !WIFSTOPPED(status)) {
        perror("waitpid");
        goto detach;
    }

    struct reg saved;
    if (priv_ptrace(PT_GETREGS, pid, (caddr_t)&saved, 0) == -1) {
        perror("PT_GETREGS");
        goto detach;
    }

    long manager = pt_call(pid,
                           trap,
                           &saved,
                           module + (intptr_t)smd_accessor,
                           0,
                           0,
                           0,
                           0);

    if (manager <= 0) {
        printf("get_Instance failed: 0x%lx\n", manager);
        result = -6;
        goto restore;
    }

    printf("DialogManager=0x%lx\n", manager);

    long r = pt_call(pid,
                     trap,
                     &saved,
                     module + (intptr_t)smd_close,
                     (uint64_t)manager,
                     0,
                     0,
                     0);

    if (r <= -100) {
        printf("CloseAndClearAllMenus call failed: %ld\n", r);
        result = -7;
    } else {
        printf("CloseAndClearAllMenus returned 0x%lx\n", r);
        result = 0;
    }

restore:
    if (priv_ptrace(PT_SETREGS, pid, (caddr_t)&saved, 0) == -1) {
        perror("restore regs");
        result = -8;
    }

detach:
    if (priv_ptrace(PT_DETACH, pid, 0, 0) == -1) {
        perror("PT_DETACH");
        result = -9;
    }

    return result;
}


int main(void)
{
    pid_t shellcore_pid = -1;

    if (find_proc_pid("SceShellCore", &shellcore_pid) != 0) {
        puts("SceShellCore not found");
        return 1;
    }

    printf("Found SceShellCore pid=%d\n", (int)shellcore_pid);

    intptr_t mb = kernel_dynlib_mapbase_addr(shellcore_pid, 0);
    intptr_t entry = kernel_dynlib_entry_addr(shellcore_pid, 0);
    if (mb <= 0 || entry != mb + (intptr_t)SC_ENTRY_OFF) {
        printf("ABORT: mapbase validation (mb=0x%llx entry=0x%llx)\n",
               (unsigned long long)(uintptr_t)mb,
               (unsigned long long)(uintptr_t)entry);
        return 1;
    }

    const struct fw_entry *fw = detect_firmware(shellcore_pid, (uintptr_t)mb);
    if (!fw) {
        puts("ABORT: firmware not recognized (unsupported version?)");
        return 1;
    }
    printf("firmware %s detected\n\n", fw->version);

    int rc = bypass_capability_check(shellcore_pid, mb, fw);
    if (rc != 0) {
        printf("Could not bypass M.2 capability check (%d)\n", rc);
        return 1;
    }

    rc = force_m2_not_connected(shellcore_pid, mb, fw);
    if (rc != 0) {
        printf("Could not force M.2 availability to NOT_CONNECTED (%d)\n", rc);
        return 1;
    }

    rc = bypass_m2_storage_wait(shellcore_pid, mb, fw);
    if (rc != 0) {
        printf("Could not bypass M.2 storage wait (%d)\n", rc);
        return 1;
    }

    if (fw->smd_close) {
        pid_t pid = -1;
        if (find_proc_pid("SceShellUI", &pid) != 0) {
            puts("SceShellUI not found");
            return 1;
        }

        printf("Found SceShellUI pid=%d\n", (int)pid);

        rc = dismiss_dialog(pid, fw->smd_close, fw->smd_accessor);
        if (rc) {
            printf("Dialog close failed (%d)\n", rc);
            return 1;
        }

        puts("Dialog close call completed");
    }

    puts("SUCCESS");
    return 0;
}
