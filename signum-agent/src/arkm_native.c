#include "arkm_abi.h"

/*
 * Freestanding ARKM-X Native Signum Component (`signum-arkm.elf` / Ring-3).
 * Compiles with -ffreestanding -D__ARKM__ with zero Linux/POSIX dependencies
 * and communicates directly with ARKM-X's native SMPv2 Ring-0 subsystem.
 */

#define ARKM_SMPV2_MAGIC_0      0x53U
#define ARKM_SMPV2_MAGIC_1      0x47U
#define ARKM_SMPV2_VERSION      0x02U
#define ARKM_SMPV2_HEADER_LEN   32U
#define ARKM_SMPV2_PAD_BOUNDARY 256U
#define ARKM_LOOPBACK_IPV4      0x7F000001U

typedef struct {
    uint32_t initialized;
    uint32_t tunnel_active;
    uint16_t edge_port;
    uint16_t local_port;
    uint64_t tx_seq;
    uint64_t rx_seq;
    uint64_t smuggling_blocked;
    uint64_t secrets_blocked;
    uint64_t kill_switches;
    uint8_t  session_key[32];
} arkm_signum_ctx_t;

static arkm_signum_ctx_t g_arkm_ctx;

static void arkm_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0U;
    }
}

static void arkm_put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFU);
}

static void arkm_put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

static void arkm_put_be64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        p[i] = (uint8_t)((v >> (56 - i * 8)) & 0xFFU);
    }
}

static uint16_t arkm_padded_len(uint16_t actual_len) {
    uint32_t rem = (uint32_t)actual_len % ARKM_SMPV2_PAD_BOUNDARY;
    if (actual_len == 0U) return ARKM_SMPV2_PAD_BOUNDARY;
    return (rem == 0U) ? actual_len : (uint16_t)(actual_len + (ARKM_SMPV2_PAD_BOUNDARY - rem));
}

int arkm_signum_init(uint16_t edge_port, uint16_t local_port) {
    arkm_zero(&g_arkm_ctx, sizeof(g_arkm_ctx));
    g_arkm_ctx.initialized = 1U;
    g_arkm_ctx.tunnel_active = 1U;
    g_arkm_ctx.edge_port = edge_port ? edge_port : 4443U;
    g_arkm_ctx.local_port = local_port ? local_port : 80U;
    g_arkm_ctx.tx_seq = 1ULL;
    g_arkm_ctx.rx_seq = 1ULL;
    return 0;
}

int arkm_signum_send_frame(uint8_t opcode, uint32_t stream_id,
                           const uint8_t *payload, uint16_t len) {
    if (!g_arkm_ctx.initialized || !g_arkm_ctx.tunnel_active) return -1;

    uint16_t padded = arkm_padded_len(len);
    uint8_t header[ARKM_SMPV2_HEADER_LEN];
    arkm_zero(header, sizeof(header));

    header[0] = ARKM_SMPV2_MAGIC_0;
    header[1] = ARKM_SMPV2_MAGIC_1;
    header[2] = ARKM_SMPV2_VERSION;
    header[3] = opcode;
    arkm_put_be32(header + 4, stream_id);
    arkm_put_be64(header + 8, g_arkm_ctx.tx_seq++);
    arkm_put_be16(header + 16, len);
    arkm_put_be16(header + 18, padded);

    arkm_net_packet_t pkt;
    pkt.ptr = (uint64_t)(uintptr_t)header;
    pkt.len = ARKM_SMPV2_HEADER_LEN;
    arkm_syscall(ARKM_SYS_NET_SEND, (uint64_t)(uintptr_t)&pkt);

    if (payload && len > 0U) {
        pkt.ptr = (uint64_t)(uintptr_t)payload;
        pkt.len = len;
        arkm_syscall(ARKM_SYS_NET_SEND, (uint64_t)(uintptr_t)&pkt);
    }
    return 0;
}

void arkm_signum_kill_switch(void) {
    if (g_arkm_ctx.initialized && g_arkm_ctx.tunnel_active) {
        arkm_signum_send_frame(0x0AU, 0U, (const uint8_t *)0, 0U);
        g_arkm_ctx.kill_switches++;
        g_arkm_ctx.tunnel_active = 0U;
    }
    arkm_zero(g_arkm_ctx.session_key, sizeof(g_arkm_ctx.session_key));
}

int arkm_signum_selftest(void) {
    if (arkm_signum_init(4443U, 80U) != 0) return -1;
    if (arkm_signum_send_frame(0x08U, 0U, (const uint8_t *)"PING", 4U) != 0) return -2;
    arkm_signum_kill_switch();
    if (g_arkm_ctx.tunnel_active != 0U || g_arkm_ctx.kill_switches != 1U) return -3;
    return 0;
}

#ifdef __ARKM__
void _start(void) {
    int rc = arkm_signum_selftest();
    arkm_ipc_message_t msg;
    arkm_zero(&msg, sizeof(msg));
    msg.sender_id = ARKM_SIGNUM_CTL_CHAN;
    msg.receiver_id = 1U;
    msg.type = (rc == 0) ? 1U : 0U;
    msg.valid = 1;
    arkm_syscall(ARKM_SYS_IPC_SEND, (uint64_t)(uintptr_t)&msg);
    arkm_syscall(ARKM_SYS_EXIT, (uint64_t)(rc == 0 ? 0 : 1));
    for (;;) { }
}
#endif
