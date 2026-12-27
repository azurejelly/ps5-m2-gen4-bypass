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

#define PTRACE_AUTHID 0x4800000000010003ULL
#define SC_ENTRY_OFF  0x80ULL
#define SC_SIG_LEN    16

#define SMD_MODULE   "Sce.Vsh.ShellUI.SystemModalDialog.dll.sprx"
#define SMD_ACCESSOR 0xC50

static const uint8_t expected_sig[SC_SIG_LEN] = {
    '[', 'D', 'D', 'D', ']', ' ', 'T', 'h',
    'e', ' ', 'D', 'D', 'D', ' ', 's', 'h'
};

struct fw_entry {
    const char *version;
    uint64_t sig_va;
    uint64_t m2_absent;
    uint64_t m2_conn_err;
    uint64_t avail_ret;    /* 0 = skip */
    uint64_t wait_entry;   /* 0 = skip; JZ entry patch */
    uint64_t wait_loop;    /* 0 = skip; loop patch (11.x+ only) */
    uint64_t wait_helper;  /* 0 = skip; helper entry (+0x2D=result, +0x43=timo, +0x46=tval) */
    uint64_t smd_close;    /* 0 = skip */
};

#define FW(v,s,a,c,ar,we,wl,wh,sc) {v,s,a,c,ar,we,wl,wh,sc}

static const struct fw_entry fw_table[] = {
    /*         ver      sig_va      absent      conn_err    avail_ret   entry      loop       helper     smd_close */
    /* 7.x — entry JZ disp is C5 not CB, helper structure differs; wait patches skipped */
    FW("7.00",  0x1B09431, 0x1DAA18F, 0x1DAA199, 0x34F398,  0,         0,         0,         0),
    FW("7.01",  0x1B09941, 0x1DAA18F, 0x1DAA199, 0x34F398,  0,         0,         0,         0),
    FW("7.20",  0x1B09215, 0x1DAA18F, 0x1DAA199, 0x34F3B8,  0,         0,         0,         0),
    FW("7.40",  0x1B15FFC, 0x1DB618F, 0x1DB6199, 0x353788,  0,         0,         0,         0),
    FW("7.60",  0x1B1A3A7, 0x1DBA18F, 0x1DBA199, 0x353788,  0,         0,         0,         0),
    FW("7.61",  0x1B1A703, 0x1DBA18F, 0x1DBA199, 0x353788,  0,         0,         0,         0),
    /* 8.x — entry JZ matches but helper has different prologue/bytes; wait patches skipped */
    FW("8.00",  0x1B81210, 0x1E324BF, 0x1E324C9, 0x36B088,  0,         0,         0,         0),
    FW("8.20",  0x1B8EFD9, 0x1E3E4BF, 0x1E3E4C9, 0x36BB18,  0,         0,         0,         0),
    FW("8.40",  0x1B8E90E, 0x1E3E4BF, 0x1E3E4C9, 0x36BB18,  0,         0,         0,         0),
    FW("8.60",  0x1B92E52, 0x1E424BF, 0x1E424C9, 0x36B8F8,  0,         0,         0,         0),
    /* 9.x — no loop patch; helper at -0x917 from entry */
    FW("9.00",  0x1B9FD5D, 0x1F07EB1, 0x1F07EBB, 0x388588,  0x668597,  0,         0x667C80,  0),
    FW("9.20",  0x1B9FAF2, 0x1F07EB1, 0x1F07EBB, 0x3882A8,  0x6682B7,  0,         0x6679A0,  0),
    FW("9.40",  0x1BA0192, 0x1F07EB1, 0x1F07EBB, 0x388978,  0x668987,  0,         0x668070,  0),
    FW("9.60",  0x1BA8B55, 0x1F13ED1, 0x1F13EDB, 0x3889E8,  0x6689F7,  0,         0x6680E0,  0),
    /* 10.x — no loop patch; helper at -0x997 from entry */
    FW("10.00", 0x1BA865F, 0x1F13843, 0x1F1384D, 0x389008,  0x679E27,  0,         0x679490,  0),
    FW("10.01", 0x1BA83A9, 0x1F13843, 0x1F1384D, 0x389008,  0x679E27,  0,         0x679490,  0),
    FW("10.20", 0x1BACCDB, 0x1F1B853, 0x1F1B85D, 0x389008,  0x679E27,  0,         0x679490,  0),
    FW("10.40", 0x1BACF9D, 0x1F1B883, 0x1F1B88D, 0x389068,  0x679D77,  0,         0x6793E0,  0),
    FW("10.60", 0x1BB1272, 0x1F1F883, 0x1F1F88D, 0x38A9C8,  0x67B607,  0,         0x67AC70,  0),
    /* 11.x — full patch set */
    FW("11.00", 0x1C3565C, 0x1FAFED5, 0x1FAFEDF, 0x39EBFD,  0x6DB73F,  0x6DB88D,  0x6DA640,  0),
    FW("11.20", 0x1C35A63, 0x1FB3ED5, 0x1FB3EDF, 0x39ECAD,  0x6DB8AF,  0x6DB9FD,  0x6DA7B0,  0),
    FW("11.40", 0x1C3592F, 0x1FB3ED5, 0x1FB3EDF, 0x39FC8D,  0x6DC88F,  0x6DC9DD,  0x6DB790,  0),
    FW("11.60", 0x1C3E7BB, 0x1FBBED5, 0x1FBBEDF, 0x3A3F8D,  0x6E42FF,  0x6E444D,  0x6E3200,  0),
    /* 12.x — full patch set */
    FW("12.00", 0x1C56C52, 0x1FD8035, 0x1FD803F, 0x3B29FD,  0x701A7F,  0x701BCD,  0x7009A0,  0),
    FW("12.02", 0x1C56FF4, 0x1FD8035, 0x1FD803F, 0x3B29FD,  0x701A7F,  0x701BCD,  0x7009A0,  0),
    FW("12.20", 0x1C56D9E, 0x1FD8035, 0x1FD803F, 0x3B29FD,  0x70272F,  0x70287D,  0x701650,  0),
    FW("12.40", 0x1C56EE7, 0x1FD8035, 0x1FD803F, 0x3B29FD,  0x70272F,  0x70287D,  0x701650,  0),
    FW("12.60", 0x1C5FF95, 0x1FE0075, 0x1FE007F, 0x3B30ED,  0x70397F,  0x703ACD,  0x7028A0,  0),
    FW("12.70", 0x1C5FEA1, 0x1FE0075, 0x1FE007F, 0x3B30ED,  0x70397F,  0x703ACD,  0x7028A0,  0),
    /* 13.x — full patch set */
    FW("13.00", 0x1D58BFE, 0x20E8105, 0x20E810F, 0x3F32DD,  0x74B7DF,  0x74B92D,  0x74A6E0,  0),
    FW("13.20", 0x1D61847, 0x20F4105, 0x20F410F, 0x3F3B1D,  0x75002F,  0x75017D,  0x74EF30,  0x93E90),
    FW("13.40", 0x1D618A4, 0x20F4105, 0x20F410F, 0x3F3C9D,  0x7501AF,  0x7502FD,  0x74F0C0,  0x93E90),
    FW("13.42", 0x1D619BA, 0x20F4105, 0x20F410F, 0x3F3C9D,  0x7501AF,  0x7502FD,  0x74F0C0,  0x93E90),
    FW("13.60", 0x1D61930, 0x20F4105, 0x20F410F, 0x3F483D,  0x750D5F,  0x750EAD,  0x74FC70,  0x94240),
};

#define FW_TABLE_SIZE (sizeof(fw_table) / sizeof(fw_table[0]))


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


static const struct fw_entry *
detect_firmware(pid_t pid, uintptr_t mb)
{
    for (size_t i = 0; i < FW_TABLE_SIZE; i++) {
        const struct fw_entry *fw = &fw_table[i];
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


static int clear_m2_test_flags(pid_t pid, intptr_t base,
                               const struct fw_entry *fw)
{
    const uintptr_t offsets[] = {
        fw->m2_absent,
        fw->m2_conn_err
    };

    const char *labels[] = {
        "M.2 absent test",
        "M.2 connection-error test"
    };

    for (size_t i = 0; i < 2; i++) {
        intptr_t addr = base + (intptr_t)offsets[i];
        uint8_t before = kernel_proc_getchar(pid, addr);

        if (kernel_proc_setchar(pid, addr, 0) != 0) {
            printf("%s clear failed at 0x%lx\n",
                   labels[i],
                   (unsigned long)addr);
            return -2;
        }

        uint8_t after = kernel_proc_getchar(pid, addr);

        printf("%s: 0x%02x -> 0x%02x at 0x%lx\n",
               labels[i],
               before,
               after,
               (unsigned long)addr);

        if (after != 0) {
            return -3;
        }
    }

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

    static const uint8_t entry_original[] = {
        0x0F, 0x84, 0xCB, 0x00, 0x00, 0x00
    };
    static const uint8_t entry_patch[] = {
        0xE9, 0x51, 0x01, 0x00, 0x00, 0x90
    };

    static const uint8_t loop_original[] = {
        0x75, 0x4E
    };
    static const uint8_t loop_patch[] = {
        0xEB, 0x06
    };

    static const uint8_t helper_entry_original[] = {
        0x85, 0xF6, 0x74, 0x51, 0x55, 0x48
    };
    static const uint8_t helper_entry_patch[] = {
        0xB8, 0x0B, 0x00, 0xA8, 0x81, 0xC3
    };

    static const uint8_t helper_result_original[] = {
        0x75, 0x1B
    };
    static const uint8_t helper_result_patch[] = {
        0xEB, 0x16
    };

    static const uint8_t helper_timeout_branch_original[] = {
        0x72, 0xDB
    };
    static const uint8_t helper_timeout_branch_patch[] = {
        0x90, 0x90
    };

    static const uint8_t helper_timeout_value_original[] = {
        0x0A
    };
    static const uint8_t helper_timeout_value_patch[] = {
        0x0B
    };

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
            fw->wait_helper + 0x2D, helper_result_original, helper_result_patch,
            sizeof(helper_result_original), { 0 }, 0
        };
        patches[npatches++] = (struct patch){
            fw->wait_helper + 0x43, helper_timeout_branch_original, helper_timeout_branch_patch,
            sizeof(helper_timeout_branch_original), { 0 }, 0
        };
        patches[npatches++] = (struct patch){
            fw->wait_helper + 0x46, helper_timeout_value_original, helper_timeout_value_patch,
            sizeof(helper_timeout_value_original), { 0 }, 0
        };
    }

    for (int p = 0; p < npatches; p++) {
        intptr_t addr = base + (intptr_t)patches[p].rva;

        for (size_t i = 0; i < patches[p].length; i++) {
            patches[p].current[i] =
                (uint8_t)kernel_proc_getchar(pid, addr + (intptr_t)i);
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


static int dismiss_dialog(pid_t pid, uint64_t smd_close)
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
                           module + SMD_ACCESSOR,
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

    int rc = clear_m2_test_flags(shellcore_pid, mb, fw);
    if (rc != 0) {
        printf("Could not clear M.2 test flags (%d)\n", rc);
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

        rc = dismiss_dialog(pid, fw->smd_close);
        if (rc) {
            printf("Dialog close failed (%d)\n", rc);
            return 1;
        }

        puts("Dialog close call completed");
    }

    puts("SUCCESS");
    return 0;
}