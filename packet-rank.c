/**
 * @file packet-rank.c
 *
 * @brief This file describes the instructions to dissect Rank packets in Wireshark.
 *
 * @author Rui Eduardo Lopes
 * Contact: ruieduardo.fa.lopes@av.it.pt
 * @author Pedro Almeida
 * Contact: pedro22@ua.pt
 *
 */

#include "config.h"

#include "epan/packet.h"
#include "epan/wscbor.h"

#define RANK_ETHERTYPE 0x7265

#define RANK_HEADER_VERSION 0xC0
#define RANK_HEADER_TYPE 0x3C
#define RANK_HEADER_RSV 0x03
#define RANK_PRIORITY 0xE0
#define RANK_LEN_LT 0x1C
#define RANK_REP_LEN_LT 0xE0
#define RANK_RSV 0x03
#define RANK_REP_RSV 0x1F

#define RANK_TYPE_EAR 0
#define RANK_TYPE_MAR 1
#define RANK_TYPE_BID 2
#define RANK_TYPE_ACC 3
#define RANK_TYPE_REF 4
#define RANK_TYPE_REP 5

static int hf_rank_pdu_version;
static int hf_rank_pdu_type;
static int hf_rank_pdu_reserved;
static int hf_rank_pdu_uuid;
static int hf_rank_len_lt;
static int hf_rank_rep_len_lt;
static int hf_rank_priority;
static int hf_rank_ear_reserved;
static int hf_rank_listener_0;
static int hf_rank_listener_1;
static int hf_rank_listener_ipv4;
static int hf_rank_listener_mac;
static int hf_rank_listener_ipv6;
static int hf_rank_listener_dds;
static int hf_rank_listener_6;
static int hf_rank_listener_7;
static int hf_rank_payload_length;
static int hf_rank_payload;
static int hf_rank_rep_reserved;
static int hf_rank_bid_value;
static int ett_rank;
static int proto_rank;
static int ett_payload;

static const value_string listener_length_names[] = {
        {0, "LEN_LT_CODE_0 (Unknown)"},
        {1, "LEN_LT_CODE_1 (Unknown)"},
        {2, "Listener has 4 bytes of representation (IPv4)"},
        {3, "Listener has 6 bytes of representation (MAC)"},
        {4, "Listener has 16 bytes of representation (IPv6)"},
        {5, "Listener has 16 bytes of representation (DDS RTPS-GUID)"},
        {6, "Listener has 64 bytes of representation"},
        {7, "Listener has 128 bytes of representation"},
};

static const value_string priority_level_names[] = {
        {0, "Priority 0 (best-effort)"},
        {1, "Priority 1"},
        {2, "Priority 2"},
        {3, "Priority 3"},
        {4, "Priority 4"},
        {5, "Priority 5"},
        {6, "Priority 6"},
        {7, "Priority 7 (high-priority)"}
};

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
    //g_print("Type is %s", val_to_str(packet_type, ranktypenames, "Unknown (0x%02x)"));

    proto_item* tree_item = proto_tree_add_item(tree, proto_rank, tvb, 0, -1, ENC_NA);
    proto_item_append_text(tree_item, ", Type %s", val_to_str(packet_type, ranktypenames, "Unknown (0x%02x)"));
    proto_tree* rank_tree = proto_item_add_subtree(tree_item, ett_rank);
    proto_tree_add_item(rank_tree, hf_rank_pdu_version, tvb, offset, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(rank_tree, hf_rank_pdu_type, tvb, offset, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(rank_tree, hf_rank_pdu_reserved, tvb, offset, 1, ENC_BIG_ENDIAN);
    offset += 1;
    proto_tree_add_item(rank_tree, hf_rank_pdu_uuid, tvb, offset, 16, ENC_BIG_ENDIAN);
    offset += 16;

    // g_print("Packet type is %d (%s), in comparison with constant of %d.\n", packet_type, val_to_str(packet_type, ranktypenames, "Unknown (0x%02x)"), RANK_TYPE_EAR);

    switch (packet_type) {
        case RANK_TYPE_EAR:
            proto_tree_add_item(rank_tree, hf_rank_priority, tvb, offset, 1, ENC_BIG_ENDIAN);
            proto_tree_add_item(rank_tree, hf_rank_len_lt, tvb, offset, 1, ENC_BIG_ENDIAN);
            proto_tree_add_item(rank_tree, hf_rank_ear_reserved, tvb, offset, 1, ENC_BIG_ENDIAN);
            offset += 1;
            // g_print("Offset has been passed over to 1\n");
            // g_print("Value is %d", hf_rank_len_lt);
            // g_print("Getting bits %d...\n", tvb_get_bits(tvb, (offset-1)*8+3, 3, ENC_BIG_ENDIAN));
            switch (tvb_get_bits(tvb, (offset-1)*8+3, 3, ENC_BIG_ENDIAN)) {
                case 0:
                    proto_tree_add_item(rank_tree, hf_rank_listener_0, tvb, offset, 4, ENC_BIG_ENDIAN);
                    offset += 4;
                    break;
                case 1:
                    proto_tree_add_item(rank_tree, hf_rank_listener_1, tvb, offset, 4, ENC_BIG_ENDIAN);
                    offset += 4;
                    break;
                case 2:
                    proto_tree_add_item(rank_tree, hf_rank_listener_ipv4, tvb, offset, 4, ENC_BIG_ENDIAN);
                    offset += 4;
                    break;
                case 3:
                    proto_tree_add_item(rank_tree, hf_rank_listener_mac, tvb, offset, 6, ENC_BIG_ENDIAN);
                    offset += 6;
                    break;
                case 4:
                    proto_tree_add_item(rank_tree, hf_rank_listener_ipv6, tvb, offset, 16, ENC_BIG_ENDIAN);
                    offset += 16;
                    break;
                case 5:
                    proto_tree_add_item(rank_tree, hf_rank_listener_dds, tvb, offset, 16, ENC_BIG_ENDIAN);
                    offset += 16;
                    break;
                case 6:
                    proto_tree_add_item(rank_tree, hf_rank_listener_6, tvb, offset, 4, ENC_BIG_ENDIAN);
                    offset += 4;
                    break;
                case 7:
                    proto_tree_add_item(rank_tree, hf_rank_listener_7, tvb, offset, 4, ENC_BIG_ENDIAN);
                    offset += 4;
                    break;
            }
            proto_tree_add_item(rank_tree, hf_rank_payload_length, tvb, offset, 2, ENC_BIG_ENDIAN);
            offset += 2;

            proto_item* ear_payload_tree_pointer = proto_tree_add_item(rank_tree, hf_rank_payload, tvb, offset, -1, ENC_BIG_ENDIAN);
            proto_tree* ear_payload_tree = proto_item_add_subtree(ear_payload_tree_pointer, ett_payload);

            dissector_handle_t cbor_handle_ear = find_dissector("cbor");
            if (cbor_handle_ear != NULL) {
                tvbuff_t* payload = tvb_new_subset_remaining(tvb, offset);
                call_dissector(cbor_handle_ear, payload, pinfo, ear_payload_tree);
            }
            else {
                g_print("CBOR dissector not found.");
            }

            break;
        case RANK_TYPE_MAR:
            proto_tree_add_item(rank_tree, hf_rank_priority, tvb, offset, 1, ENC_BIG_ENDIAN);
            proto_tree_add_item(rank_tree, hf_rank_len_lt, tvb, offset, 1, ENC_BIG_ENDIAN);
            proto_tree_add_item(rank_tree, hf_rank_ear_reserved, tvb, offset, 1, ENC_BIG_ENDIAN);
            offset += 1;
            switch (tvb_get_bits(tvb, (offset-1)*8+3, 3, ENC_BIG_ENDIAN)) {
                case 0:
                    proto_tree_add_item(rank_tree, hf_rank_listener_0, tvb, offset, 4, ENC_BIG_ENDIAN);
                    offset += 4;
                    break;
                case 1:
                    proto_tree_add_item(rank_tree, hf_rank_listener_1, tvb, offset, 4, ENC_BIG_ENDIAN);
                    offset += 4;
                    break;
                case 2:
                    proto_tree_add_item(rank_tree, hf_rank_listener_ipv4, tvb, offset, 4, ENC_BIG_ENDIAN);
                    offset += 4;
                    break;
                case 3:
                    proto_tree_add_item(rank_tree, hf_rank_listener_mac, tvb, offset, 6, ENC_BIG_ENDIAN);
                    offset += 6;
                    break;
                case 4:
                    proto_tree_add_item(rank_tree, hf_rank_listener_ipv6, tvb, offset, 16, ENC_BIG_ENDIAN);
                    offset += 16;
                    break;
                case 5:
                    proto_tree_add_item(rank_tree, hf_rank_listener_dds, tvb, offset, 16, ENC_BIG_ENDIAN);
                    offset += 16;
                    break;
                case 6:
                    proto_tree_add_item(rank_tree, hf_rank_listener_6, tvb, offset, 4, ENC_BIG_ENDIAN);
                    offset += 4;
                    break;
                case 7:
                    proto_tree_add_item(rank_tree, hf_rank_listener_7, tvb, offset, 4, ENC_BIG_ENDIAN);
                    offset += 4;
                    break;
            }
            proto_tree_add_item(rank_tree, hf_rank_payload_length, tvb, offset, 2, ENC_BIG_ENDIAN);
            offset += 2;

            proto_item* mar_payload_tree_pointer = proto_tree_add_item(rank_tree, hf_rank_payload, tvb, offset, -1, ENC_BIG_ENDIAN);
            proto_tree* mar_payload_tree = proto_item_add_subtree(mar_payload_tree_pointer, ett_payload);

            dissector_handle_t cbor_handle_mar = find_dissector("cbor");
            if (cbor_handle_mar != NULL) {
                tvbuff_t* payload = tvb_new_subset_remaining(tvb, offset);
                call_dissector(cbor_handle_mar, payload, pinfo, mar_payload_tree);
            }
            else {
                g_print("CBOR dissector not found.");
            }
            break;
        case RANK_TYPE_BID:
            proto_tree_add_item(rank_tree, hf_rank_bid_value, tvb, offset, 4, ENC_BIG_ENDIAN);
            break;
        case RANK_TYPE_ACC:
            break;
        case RANK_TYPE_REF:
            break;
        case RANK_TYPE_REP:
            proto_tree_add_item(rank_tree, hf_rank_rep_len_lt, tvb, offset, 1, ENC_BIG_ENDIAN);
            proto_tree_add_item(rank_tree, hf_rank_rep_reserved, tvb, offset, 1, ENC_BIG_ENDIAN);
            offset += 1;
            switch (tvb_get_bits(tvb, (offset-1)*8, 3, ENC_BIG_ENDIAN)) {
                case 0:
                    proto_tree_add_item(rank_tree, hf_rank_listener_0, tvb, offset, 4, ENC_BIG_ENDIAN);
                    offset += 4;
                    break;
                case 1:
                    proto_tree_add_item(rank_tree, hf_rank_listener_1, tvb, offset, 4, ENC_BIG_ENDIAN);
                    offset += 4;
                    break;
                case 2:
                    proto_tree_add_item(rank_tree, hf_rank_listener_ipv4, tvb, offset, 4, ENC_BIG_ENDIAN);
                    offset += 4;
                    break;
                case 3:
                    proto_tree_add_item(rank_tree, hf_rank_listener_mac, tvb, offset, 6, ENC_BIG_ENDIAN);
                    offset += 6;
                    break;
                case 4:
                    proto_tree_add_item(rank_tree, hf_rank_listener_ipv6, tvb, offset, 16, ENC_BIG_ENDIAN);
                    offset += 16;
                    break;
                case 5:
                    proto_tree_add_item(rank_tree, hf_rank_listener_dds, tvb, offset, 16, ENC_BIG_ENDIAN);
                    offset += 16;
                    break;
                case 6:
                    proto_tree_add_item(rank_tree, hf_rank_listener_6, tvb, offset, 4, ENC_BIG_ENDIAN);
                    offset += 4;
                    break;
                case 7:
                    proto_tree_add_item(rank_tree, hf_rank_listener_7, tvb, offset, 4, ENC_BIG_ENDIAN);
                    offset += 4;
                    break;
            }
            break;
    }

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
            },
            { &hf_rank_len_lt, {
                 "Listener length", "rank.len_lt", FT_UINT8, 3, VALS(listener_length_names), RANK_LEN_LT, NULL, HFILL}
            },
            { &hf_rank_rep_len_lt, {
                 "Listener length", "rank.rep_len_lt", FT_UINT8, 3, VALS(listener_length_names), RANK_REP_LEN_LT, NULL, HFILL}
            },
            { &hf_rank_priority, {
                  "Priority", "rank.priority", FT_UINT8, 3, VALS(priority_level_names), RANK_PRIORITY, NULL, HFILL}
            },
            { &hf_rank_ear_reserved, {
                 "Reserved EAR field", "rank.ear_rsv", FT_UINT8, 2, NULL, RANK_RSV, NULL, HFILL}
            },
            { &hf_rank_listener_0, {
                 "Listener ID (Code-0-formatted)", "rank.listener.code0", FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL}
            },
            { &hf_rank_listener_1, {
                 "Listener ID (Code-1-formatted)", "rank.listener.code1", FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL}
            },
            { &hf_rank_listener_ipv4, {
                  "Listener ID (IPv4)", "rank.listener.ipv4", FT_IPv4, BASE_NONE, NULL, 0x0, NULL, HFILL}
            },
            { &hf_rank_listener_mac, {
                  "Listener ID (MAC)", "rank.listener.mac", FT_ETHER, BASE_NONE, NULL, 0x0, NULL, HFILL}
            },
            { &hf_rank_listener_ipv6, {
                  "Listener ID (IPv6)", "rank.listener.ipv6", FT_IPv6, BASE_NONE, NULL, 0x0, NULL, HFILL}
            },
            { &hf_rank_listener_dds, {
                  "Listener ID (DDS' RTPS GUID)", "rank.listener.dds", FT_GUID, BASE_NONE, NULL, 0x0, NULL, HFILL}
            },
            { &hf_rank_listener_6, {
                  "Listener ID (Code-6-formatted)", "rank.listener.code6", FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL}
            },
            { &hf_rank_listener_7, {
                   "Listener ID (Code-7-formatted)", "rank.listener.code7", FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL}
            },
            { &hf_rank_payload_length, {
                   "Payload length", "rank.payload_length", FT_UINT16, 16, NULL, 0x0, NULL, HFILL}
            },
            { &hf_rank_payload, {
                   "Payload", "rank.payload", FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL}
            },
            { &hf_rank_rep_reserved, {
                   "Reserved field", "rank.rep_rsv", FT_UINT8, 5, NULL, RANK_REP_RSV, NULL, HFILL}
            },
            { &hf_rank_bid_value, {
                    "Value", "rank.bid_value", FT_UINT32, BASE_DEC, NULL, 0x0, NULL, HFILL}
            }
    };

    // Setup protocol subtree array.
    static int* ett[] = {
            &ett_rank,
            &ett_payload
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