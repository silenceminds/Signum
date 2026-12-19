#ifndef SIGNUM_ARKM_ABI_H
#define SIGNUM_ARKM_ABI_H

#include <stdint.h>
#include <stddef.h>

/*
 * Native ARKM-X Kernel ABI for Signum (`arkm-kernel` custom x86_64 OS).
 * ARKM-X is a freestanding custom kernel (not a Linux/POSIX fork) using
 * int $0x80 syscalls, LUNA FS, ARKM IPC, Enclaves, and native SMPv2 ABI.
 */

#define ARKM_SYS_ALLOC_PAGES 1ULL
#define ARKM_SYS_DISK_WRITE  2ULL
#define ARKM_SYS_DISK_READ   3ULL
#define ARKM_SYS_RUN_APP     4ULL
#define ARKM_SYS_IPC_SEND    5ULL
#define ARKM_SYS_IPC_RECV    6ULL
#define ARKM_SYS_EXIT        7ULL
#define ARKM_SYS_NET_SEND    8ULL

#define ARKM_SIGNUM_CTL_CHAN 0x53470001U

typedef struct {
    uint32_t sender_id;
    uint32_t receiver_id;
    uint32_t type;
    char payload[128];
    int valid;
} arkm_ipc_message_t;

typedef struct {
    uint64_t ptr;
    uint16_t len;
} arkm_net_packet_t;

#if defined(__ARKM__) && defined(__x86_64__)
static inline uint64_t arkm_syscall(uint64_t sys_num, uint64_t param) {
    uint64_t ret;
    __asm__ volatile ("int $0x80" : "=a"(ret) : "D"(sys_num), "S"(param) : "memory");
    return ret;
}
#else
static inline uint64_t arkm_syscall(uint64_t sys_num, uint64_t param) {
    (void)sys_num;
    (void)param;
    return 0ULL;
}
#endif

#endif /* SIGNUM_ARKM_ABI_H */
