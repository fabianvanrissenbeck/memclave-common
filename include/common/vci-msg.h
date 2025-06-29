/** vci-msg.h - header defining the message format used to communicate with virtual CIs */

#ifndef COMMON_VCI_H
#define COMMON_VCI_H

#ifndef COMMON_VCI_PREVENT_INCLUDES
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#endif

#define VCI_SOCKET_NAME "/tmp/vci.sock"

typedef enum vci_msg_type {
    /** returned when receiving invalid message */
    VCI_MSG_ERR = -3,
    /** local system error */
    VCI_SYS_ERR = -2,
    /** returned if DPUs are in an inconsistent state */
    VCI_ERR = -1,
    /** standard response for most commands */
    VCI_OK,
    /** check whether a given rank is present */
    VCI_PRESENT,
    /** response to VCI_PRESENT */
    VCI_IS_PRESENT,
    /** get the current state of the DPU MUX */
    VCI_QRY_MUX,
    /** response to VCI_QRY_MUX */
    VCI_QRY_RES,
    /** release control over the MUX and resume computation on the DPU */
    VCI_REL_MUX,
} vci_msg_type;

/** message structure passed over the unix socket */
typedef struct vci_msg {
    int8_t type;
    union {
        struct {
            uint8_t ci_nr;
            uint8_t done_bits;
            uint8_t fault_bits;
        };
        struct {
            uint8_t line_nr;
            uint8_t mask;
            uint8_t resp;
        };
    };

    uint32_t rank_nr;
} vci_msg;

_Static_assert(sizeof(vci_msg) == 8, "ci_msg struct packed incorrectly");
_Static_assert(offsetof(vci_msg, ci_nr) == 1, "ci_msg incorrectly ordered");
_Static_assert(offsetof(vci_msg, done_bits) == 2, "ci_msg incorrectly ordered");
_Static_assert(offsetof(vci_msg, fault_bits) == 3, "ci_msg incorrectly ordered");
_Static_assert(offsetof(vci_msg, rank_nr) == 4, "ci_msg incorrectly ordered");

static inline uint64_t vci_msg_to_qword(vci_msg msg) {
    uint64_t res;

    _Static_assert(sizeof(msg) == sizeof(res), "vci_msg packed incorrectly");
    memcpy(&res, &msg, sizeof(msg));

    return res;
}

static inline vci_msg vci_msg_from_qword(uint64_t word) {
    vci_msg res;

    _Static_assert(sizeof(word) == sizeof(res), "vci_msg packed incorrectly");
    memcpy(&res, &word, sizeof(word));

    return res;
}

static inline void vci_msg_to_string(vci_msg msg, char buf[120]) {
    static const char* type_to_string[] = {
        "VCI_MSG_ERR",
        "VCI_SYS_ERR",
        "VCI_ERR",
        "VCI_OK",
        "VCI_PRESENT",
        "VCI_IS_PRESENT",
        "VCI_QRY_MUX",
        "VCI_QRY_RES",
        "VCI_REL_MUX",
    };

    if (msg.type >= VCI_MSG_ERR && msg.type <= VCI_REL_MUX) {
        snprintf(
            buf, 120,
            "{ .type = %s, .ci_nr = %u, .done_bits = %02x, .fault_bits = %02x, .rank_nr = %02u }",
            type_to_string[msg.type - VCI_MSG_ERR], msg.ci_nr, msg.done_bits, msg.fault_bits, msg.rank_nr
        );
    } else {
        snprintf(
            buf, 120,
            "{ .type = %d, .ci_nr = %u, .done_bits = %02x, .fault_bits = %02x, .rank_nr = %02u }",
            msg.type, msg.ci_nr, msg.done_bits, msg.fault_bits, msg.rank_nr
        );
    }
}

#endif
