#ifndef COMMON_DPU_MSG_H
#define COMMON_DPU_MSG_H

#include "aes.h"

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

    // begin DPU issued messages
    MSG_ACK = 0x100,
    MSG_INVALID,
    MSG_PONG,
} msg_type;

typedef struct msg_header {
    uint32_t type;
    uint32_t size;
    uint64_t mac;
} msg_header;

_Static_assert(sizeof(msg_header) == 16, "size of msg_header must be the same as in the linker script");

typedef struct msg_copy_decrypt_header {
    uint32_t size;
    uint32_t target;
    /* copy_decrypt carries a separate mac, so that we can verify the integrity of the command
     * before we have to move any data in MRAM. Otherwise we would have to copy a very large
     * buffer, which we cannot recover from in case of verification failure. */
    uint64_t mac;
} msg_copy_decrypt_header;

typedef union msg_data {
    struct {
        aes_block otp;
    } init;
    struct {
        aes_block key;
    } set_key;
    struct {
        aes_block key;
        aes_block nonce;
        aes_block otp;
    } change_key;
    struct {
        uint64_t data;
    } ping;
    struct {
        uint64_t data;
    } pong;
    struct {
        /* the header is encrypted as if it was the payload - the data is encrypted
         * in a separate step */
        msg_copy_decrypt_header header;
        uint64_t data[];
    } copy_decrypt;
    struct {
        uint32_t size;
        uint32_t target;
    } copy_encrypt;
} msg_data;

_Static_assert(sizeof(msg_data) < 0x2000000 - sizeof(msg_header), "msg_data is larger than public mram segment");
_Static_assert(_Alignof(msg_data) == _Alignof(uint64_t), "msg_data should have the same alignment as uint64_t");

#endif
