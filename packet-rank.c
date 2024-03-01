#include "config.h"

#include <epan/packet.h>

#define RANK_ETHERTYPE 0x7265

static int proto_rank;

static int dissect_rank(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree _U_, void* data _U_) {
    col_set_str(pinfo->cinfo, COL_PROTOCOL, "Rank");

    // Clear the info column.
    col_clear(pinfo->cinfo, COL_INFO);

    //proto_item* tree_item = proto_tree_add_item(tree, proto_rank, tvb, 0, -1, ENC_NA);

    return tvb_captured_length(tvb);
}

void proto_register_rank(void) {
    proto_rank = proto_register_protocol(
            "Rank Protocol", // The name of the protocol.
            "Rank",          // A short name of the protocol.
            "rank"           // The name of the filter.
            );
}

void proto_reg_handoff_rank(void) {
    static dissector_handle_t rank_handle;

    rank_handle = create_dissector_handle(dissect_rank, proto_rank);
    dissector_add_uint("ethertype", RANK_ETHERTYPE, rank_handle);
}