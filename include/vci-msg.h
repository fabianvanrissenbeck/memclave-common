/** vci-msg.h - header defining the message format used to communicate with virtual CIs */

#ifndef COMMON_VCI_H
#define COMMON_VCI_H

#include <stdint.h>
#include <stddef.h>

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
    /** set up the MUX for host access */
    VCI_ACQ_MUX,
    /** set up the MUX for DPU access */
    VCI_REL_MUX,
    /** response to CI_GET_STATUS */
    VCI_STATUS,
    /** get the done and fault status */
    VCI_GET_STATUS,
    /** recover a potential fault and set the PC to 0 */
    VCI_RST_DPUS,
} vci_msg_type;

/** message structure passed over the unix socket */
typedef struct vci_msg {
    int8_t type;
    uint8_t ci_nr;
    uint8_t done_bits;
    uint8_t fault_bits;
    uint32_t rank_nr;
} vci_msg;

_Static_assert(sizeof(vci_msg) == 8, "ci_msg struct packed incorrectly");
_Static_assert(offsetof(vci_msg, ci_nr) == 1, "ci_msg incorrectly ordered");
_Static_assert(offsetof(vci_msg, done_bits) == 2, "ci_msg incorrectly ordered");
_Static_assert(offsetof(vci_msg, fault_bits) == 3, "ci_msg incorrectly ordered");
_Static_assert(offsetof(vci_msg, rank_nr) == 4, "ci_msg incorrectly ordered");

#endif
