#ifndef COMMON_DPU_MSG_H
#define COMMON_DPU_MSG_H

#include "aes.h"

typedef enum msg_type {
    // begin unauthenticated host issued messages
    MSG_NOP,
    MSG_INIT,
    MSG_SET_KEY,
    MSG_CHANGE_KEY,
    // begin authenticated host issued messages
    MSG_PING,

    // begin unauthenticated DPU issued messages
    MSG_ACK,
    MSG_INVALID,

    // begin authenticated DPU issued messages
    MSG_PONG,
} msg_type;

typedef struct msg_header {
    uint32_t type;
    uint32_t size;
    uint64_t mac;
} msg_header;

_Static_assert(sizeof(msg_header) == 16, "size of msg_header must be the same as in the linker script");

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
} msg_data;

#endif
