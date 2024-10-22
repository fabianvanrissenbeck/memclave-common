#ifndef COMMON_DPU_MSG_H
#define COMMON_DPU_MSG_H

#include "aes.h"

#include <stddef.h>

typedef enum msg_type {
    // begin unauthenticated host issued messages
    MSG_NOP = 0x0,
    MSG_INIT,
    MSG_SET_KEY,
    MSG_CHANGE_KEY,
    // begin authenticated host issued messages
    MSG_PING = 0x10,

    MSG_COPY_DECRYPT,
    MSG_COPY_ENCRYPT,
    MSG_BEGIN_COMPUTE,

    // begin DPU issued messages
    MSG_ACK = 0x40,
    MSG_INVALID,
    MSG_PONG,
} msg_type;

/**
 * [0-6]    Message Type
 * [7]      Broadcast Flag
 * [8-19]   Sender ID
 * [20-31]  Receiver ID
 */
typedef uint32_t msg_header_param;

static inline msg_type msg_make_param(msg_type type, bool bcast, uint16_t sender, uint16_t receiver) {
    return (uint32_t) type | (uint32_t) bcast << 7 | (uint32_t) (sender & 0x3FF) << 8 | (uint32_t) (receiver & 0x3FF) << 20;
}

static inline msg_type msg_get_type(msg_header_param p) {
    return p & 0x7F;
}

static inline bool msg_get_bcast(msg_header_param p) {
    return p >> 7 & 1;
}

static inline uint16_t msg_get_sender_id(msg_header_param p) {
    return p >> 8 & 0x3FF;
}

static inline uint16_t msg_get_receiver_id(msg_header_param p) {
    return p >> 20 & 0x3FF;
}

/**
 * Header of all messages transmitted between DPU and host. This header is usually
 * authenticated. Unused fields must be set to zero.
 */
typedef struct msg_header {
    msg_header_param param;
    /** message count used while encrypting the message */
    uint32_t count;
    /** MAC of the msg_header structure, set to zero when calculating the MAC. */
    uint64_t mac;
    /** optional data which is encrypted (via CTR- or CCM-mode) */
    union {
        uint64_t ping;
        aes_block otp;
        aes_block key;
        struct {
            aes_block key;
            union {
                // we use the lowest two bytes for the dpu_id
                // these are never used within the nonce, because
                // aes_ccm only supports nonces up to 13 bytes
                aes_block nonce;
                struct {
                    uint8_t pad[14];
                    uint16_t dpu_id;
                };
            };
            aes_block otp;
        } change_key;
        /**
         * If type is COPY_ENCRYPT, encrypt data in target and move it to g_msg_data.
         * If type is COPY_DECRYPT, decrypt data in g_msg_data and move it to target.
         * The data_mac is computed independently of the other mac. This way we can avoid
         * unauthorized data transfers.
         */
        struct {
            uint32_t size;
            uint32_t target;
            uint32_t count;
            uint64_t data_mac;
        } copy;
        struct {
            uint32_t model_addr;
            uint32_t data_addr;
            uint32_t data_sz;
            uint32_t output_addr;
        } compute;
    } opt;
} msg_header;

_Static_assert(sizeof(msg_header) == 64, "size of msg_header must be the same as in the linker script");
_Static_assert(_Alignof(msg_header) % 8 == 0, "msg_header must be 8-byte aligned");
_Static_assert(_Alignof(((msg_header*) 0)->opt) % 8 == 0, "optional data must be 8-byte aligned for decryption");

#endif
