#include "config.h"

#include <epan/packet.h>

#define RANK_ETHERTYPE 0x7265

#define RANK_HEADER_VERSION 0xC0
#define RANK_HEADER_TYPE 0x3C
#define RANK_HEADER_RSV 0x03

static int hf_rank_pdu_version;
static int hf_rank_pdu_type;
static int hf_rank_pdu_reserved;
static int hf_rank_pdu_uuid;
static int ett_rank;
static int proto_rank;

static const value_string ranktypenames[] = {
        {0, "EAR"},
        {1, "MAR"},
        {2, "BID"},
        {3, "ACC"},
        {4, "REF"},
        {5, "REP"}
};

static int dissect_rank(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree _U_, void* data _U_) {
    int offset = 0;
    //uint8_t packet_type = tvb_get_gint8(tvb, 0);
    uint8_t packet_type = tvb_get_bits(tvb, 2, 4, ENC_BIG_ENDIAN);

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "Rank");

    // Clear the info column and fill it with proper information.
    col_clear(pinfo->cinfo, COL_INFO);
    col_add_fstr(pinfo->cinfo, COL_INFO, "Type %s", val_to_str(packet_type, ranktypenames, "Unknown (0x%02x)"));
    g_print("Type is %s", val_to_str(packet_type, ranktypenames, "Unknown (0x%02x)"));

    proto_item* tree_item = proto_tree_add_item(tree, proto_rank, tvb, 0, -1, ENC_NA);
    proto_item_append_text(tree_item, ", Type %s", val_to_str(packet_type, ranktypenames, "Unknown (0x%02x)"));
    proto_tree* rank_tree = proto_item_add_subtree(tree_item, ett_rank);
    proto_tree_add_item(rank_tree, hf_rank_pdu_version, tvb, offset, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(rank_tree, hf_rank_pdu_type, tvb, offset, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(rank_tree, hf_rank_pdu_reserved, tvb, offset, 1, ENC_BIG_ENDIAN);
    offset += 1;
    proto_tree_add_item(rank_tree, hf_rank_pdu_uuid, tvb, offset, 16, ENC_BIG_ENDIAN);
    offset += 16;

    return tvb_captured_length(tvb);
}

void proto_register_rank(void) {
    // Create header fields for Rank.
    static hf_register_info header_fields[] = {
            { &hf_rank_pdu_version, {
                 "Rank version", "rank.version", FT_UINT8, 2, NULL, RANK_HEADER_VERSION, NULL, HFILL}
            },
            { &hf_rank_pdu_type, {
                 "Message type", "rank.type", FT_UINT8, 4, VALS(ranktypenames), RANK_HEADER_TYPE, NULL, HFILL}
            },
            { &hf_rank_pdu_reserved, {
                 "Reserved field", "rank.rsv", FT_UINT8, 2, NULL, RANK_HEADER_RSV, NULL, HFILL}
            },
            { &hf_rank_pdu_uuid, {
                 "UUID", "rank.uuid", FT_GUID, BASE_NONE, NULL, 0x0, NULL, HFILL}
            }
    };

    // Setup protocol subtree array.
    static int* ett[] = {
            &ett_rank
    };

    proto_rank = proto_register_protocol(
            "Rank Protocol", // The name of the protocol.
            "Rank",          // A short name of the protocol.
            "rank"           // The name of the filter.
            );

    proto_register_field_array(proto_rank, header_fields, array_length(header_fields));
    proto_register_subtree_array(ett, array_length(ett));
}

void proto_reg_handoff_rank(void) {
    static dissector_handle_t rank_handle;

    rank_handle = create_dissector_handle(dissect_rank, proto_rank);
    dissector_add_uint("ethertype", RANK_ETHERTYPE, rank_handle);
}