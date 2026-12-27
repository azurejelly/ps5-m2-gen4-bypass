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

#define SMD_MODULE   "Sce.Vsh.ShellUI.SystemModalDialog.dll.sprx"
#define SMD_ACCESSOR 0xC50
#define SMD_CLOSE_ALL 0x93E90

#define M2_ABSENT_RVA                    0x20F4105
#define M2_CONNECTION_ERROR_RVA          0x20F410F
#define M2_AVAILABILITY_GETTER_RETURN_RVA 0x3F3C9D
#define M2_WAIT_PENDING_BRANCH_RVA       0x7501AF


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


static int clear_m2_test_flags(pid_t pid)
{
    intptr_t base = kernel_dynlib_mapbase_addr(pid, 0);

    if (base <= 0) {
        puts("Could not resolve SceShellCore base");
        return -1;
    }

    const uintptr_t offsets[] = {
        M2_ABSENT_RVA,
        M2_CONNECTION_ERROR_RVA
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


static int force_m2_not_connected(pid_t pid)
{
    intptr_t base = kernel_dynlib_mapbase_addr(pid, 0);

    if (base <= 0) {
        puts("Could not resolve SceShellCore base for availability patch");
        return -1;
    }

    intptr_t addr = base + M2_AVAILABILITY_GETTER_RETURN_RVA;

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


static int bypass_m2_storage_wait(pid_t pid)
{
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
    } patches[] = {
        {
            0x7501AF,
            entry_original,
            entry_patch,
            sizeof(entry_original),
            { 0 },
            0
        },
        {
            0x7502FD,
            loop_original,
            loop_patch,
            sizeof(loop_original),
            { 0 },
            0
        },
        {
            0x74F0C0,
            helper_entry_original,
            helper_entry_patch,
            sizeof(helper_entry_original),
            { 0 },
            0
        },
        {
            0x74F0ED,
            helper_result_original,
            helper_result_patch,
            sizeof(helper_result_original),
            { 0 },
            0
        },
        {
            0x74F103,
            helper_timeout_branch_original,
            helper_timeout_branch_patch,
            sizeof(helper_timeout_branch_original),
            { 0 },
            0
        },
        {
            0x74F106,
            helper_timeout_value_original,
            helper_timeout_value_patch,
            sizeof(helper_timeout_value_original),
            { 0 },
            0
        }
    };

    intptr_t base = kernel_dynlib_mapbase_addr(pid, 0);

    if (base <= 0) {
        puts("Could not resolve SceShellCore base for M.2 wait patch");
        return -1;
    }

    for (size_t p = 0; p < sizeof(patches) / sizeof(patches[0]); p++) {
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

    for (size_t p = 0;
         p < sizeof(patches) / sizeof(patches[0]) && rc == 0;
         p++) {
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
        for (size_t p = 0; p < sizeof(patches) / sizeof(patches[0]); p++) {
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


static int dismiss_dialog(pid_t pid)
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
                     module + SMD_CLOSE_ALL,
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

    int rc = clear_m2_test_flags(shellcore_pid);
    if (rc != 0) {
        printf("Could not clear M.2 test flags (%d)\n", rc);
        return 1;
    }

    rc = force_m2_not_connected(shellcore_pid);
    if (rc != 0) {
        printf("Could not force M.2 availability to NOT_CONNECTED (%d)\n", rc);
        return 1;
    }

    rc = bypass_m2_storage_wait(shellcore_pid);
    if (rc != 0) {
        printf("Could not bypass M.2 storage wait (%d)\n", rc);
        return 1;
    }

    pid_t pid = -1;
    if (find_proc_pid("SceShellUI", &pid) != 0) {
        puts("SceShellUI not found");
        return 1;
    }

    printf("Found SceShellUI pid=%d\n", (int)pid);

    rc = dismiss_dialog(pid);
    if (rc) {
        printf("Dialog close failed (%d)\n", rc);
        return 1;
    }

    puts("Dialog close call completed");
    return 0;
}