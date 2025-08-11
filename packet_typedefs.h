#include <stdlib.h>
#include <stdint.h>

#ifndef PACKET_TYPEDEFS_H
#define PACKET_TYPEDEFS_H

// ==================== PCAP File Structures ====================
typedef struct pcap_hdr_s {
    uint32_t magic_number;   /* magic number */
    uint16_t version_major;  /* major version number */
    uint16_t version_minor;  /* minor version number */
    int32_t  thiszone;       /* GMT to local correction */
    uint32_t sigfigs;        /* accuracy of timestamps */
    uint32_t snaplen;        /* max length of captured packets, in octets */
    uint32_t network;        /* data link type */
} pcap_hdr_t;

typedef struct pcaprec_hdr_s {
    uint32_t ts_sec;         /* timestamp seconds */
    uint32_t ts_usec;        /* timestamp microseconds */
    uint32_t incl_len;       /* number of octets of packet saved in file */
    uint32_t orig_len;       /* actual length of packet */
} pcaprec_hdr_t;

// Metadata structure for a single packet
typedef struct packet_s {
    pcaprec_hdr_t header;
    uint8_t *data; // to be dynamically allocated
} packet_t;

// ==================== LAYER 2 (Data Link) ====================
enum layer_2_type {
    ethernet = 1,
    EEE802_11 = 105,
    linktype_raw = 101,
};

// Ethernet header
typedef struct {
    uint8_t dst_mac[6];
    uint8_t src_mac[6];
    uint16_t ethertype;
} ethernet_hdr_t;

// 802.11 WiFi header (basic format)
typedef struct {
    uint16_t frame_control;
    uint16_t duration_id;
    uint8_t  addr1[6];
    uint8_t  addr2[6];
    uint8_t  addr3[6];
    uint16_t seq_control;
    // addr4 is optional depending on frame type
} wifi_hdr_t;

// General Layer 2 header union
typedef struct {
    enum layer_2_type type;           // Layer 2 protocol type
    uint16_t header_len;     // Actual header length
    uint16_t next_protocol;  // Next layer protocol type
    union {
        ethernet_hdr_t ethernet;
        wifi_hdr_t wifi;
    } header;
} layer2_info_t;

// ==================== LAYER 3 (Network) ====================
enum layer_3_type {
    IPv4 = 0x0800,
    IPv6 = 0x86DD,
    ARP  = 0x0806,
    RARP = 0x8035,
    VLAN = 0x8100,
    MPLS = 0x8847,
};

// IPv4 header
typedef struct {
    uint8_t  version_ihl;              // Version (4) + IHL (4)
    uint8_t  dscp_ecn;                 // DSCP (6) + ECN (2)
    uint16_t total_length;
    uint16_t identification;
    uint16_t flags_fragment_offset;    // Flags (3) + Fragment Offset (13)
    uint8_t  ttl;
    uint8_t  protocol;
    uint16_t checksum;
    uint32_t src_ip;
    uint32_t dst_ip;
    // Options may follow (variable length)
} ipv4_hdr_t;

// IPv6 header
typedef struct {
    uint32_t version_traffic_flow;     // Version (4) + Traffic Class (8) + Flow Label (20)
    uint16_t payload_length;
    uint8_t  next_header;
    uint8_t  hop_limit;
    uint8_t  src_addr[16];
    uint8_t  dst_addr[16];
} ipv6_hdr_t;

// ARP header
typedef struct {
    uint16_t htype;    // Hardware type (1 for Ethernet)
    uint16_t ptype;    // Protocol type (0x0800 for IPv4)
    uint8_t  hlen;     // Hardware address length (6 for MAC)
    uint8_t  plen;     // Protocol address length (4 for IPv4)
    uint16_t oper;     // Operation (1 for Request, 2 for Reply)
    uint8_t  sha[6];   // Sender MAC address
    uint8_t  spa[4];   // Sender IP address
    uint8_t  tha[6];   // Target MAC address
    uint8_t  tpa[4];   // Target IP address
} arp_hdr_t;

// General Layer 3 header union
typedef struct {
    enum layer_3_type type;          // Layer 3 protocol type (ethertype)
    uint16_t header_len;        // Actual header length
    uint8_t  next_protocol;     // Next layer protocol type
    uint8_t  version;           // IP version (4 or 6 or 0/noip)
    // Source and destination addresses in unified format
    uint8_t src_addr[16];    // IPv4 uses first 4 bytes, IPv6 uses all 16
    uint8_t dst_addr[16];    // IPv4 uses first 4 bytes, IPv6 uses all 16
    union {
        ipv4_hdr_t ipv4;
        ipv6_hdr_t ipv6;
        arp_hdr_t arp;
    } header;
} layer3_info_t;

// ==================== LAYER 4 (Transport) ====================
enum layer_4_type {
    ICMP = 1,
    TCP  = 6,
    UDP  = 17,
    ICMPV6 = 58,
    SCTP = 132,
};

// TCP header
typedef struct {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq_num;
    uint32_t ack_num;
    uint16_t data_offset_flags;        // Data Offset (4) + Reserved (3) + Flags (9)
    uint16_t window_size;
    uint16_t checksum;
    uint16_t urgent_pointer;
    // Options may follow (variable length)
} tcp_hdr_t;

// UDP header
typedef struct {
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t length;
    uint16_t checksum;
} udp_hdr_t;

// ICMP header
typedef struct {
    uint8_t  type;
    uint8_t  code;
    uint16_t checksum;
    uint32_t rest;  // Varies by type/code
} icmp_hdr_t;

// General Layer 4 header union
typedef struct {
    uint8_t  protocol;       // Layer 4 protocol type
    uint16_t header_len;     // Actual header length
    uint16_t src_port;       // Source port (0 for non-port protocols)
    uint16_t dst_port;       // Destination port (0 for non-port protocols)
    uint16_t payload_len;    // Length of payload data
    union {
        tcp_hdr_t tcp;
        udp_hdr_t udp;
        icmp_hdr_t icmp;
    } header;
} layer4_info_t;

// packet
typedef struct {
    layer2_info_t *layer2;
    layer3_info_t *layer3;
    layer4_info_t *layer4;
} packet_info_t;

// ==================== QUIC (Application Layer) ====================
#define QUIC_MAX_CID_LEN 20
#define QUIC_MAX_PACKET_NUM_LEN 4

typedef struct {
    uint8_t  flags;          // Header flags
    uint32_t version;        // QUIC version
    uint8_t  dcid_len;       // Destination Connection ID Length
    uint8_t  dcid[QUIC_MAX_CID_LEN];
    uint8_t  scid_len;       // Source Connection ID Length
    uint8_t  scid[QUIC_MAX_CID_LEN];
    uint64_t token_len;      // Token Length (variable int)
    uint8_t  *token;         // Token (variable length)
    uint64_t length;         // Payload length
    uint8_t  packet_num_len; // Packet number length
    uint8_t  packet_number[QUIC_MAX_PACKET_NUM_LEN];
} quic_initial_packet_t;

// ==================== GENERAL PACKET STRUCTURE ====================
typedef struct {
    // Raw packet data
    uint8_t *raw_data;
    uint32_t total_len;
    uint32_t captured_len;
    
    // Parsed layer information
    layer2_info_t layer2;
    layer3_info_t layer3;
    layer4_info_t layer4;
    
    // Payload information  
    uint8_t *payload;
    uint32_t payload_len;
    uint32_t payload_offset;
    
    // Parsing status
    uint8_t layers_parsed;   // Bitmask: bit 0=L2, bit 1=L3, bit 2=L4
    uint8_t parse_errors;    // Error flags
} parsed_packet_t;

// ==================== PARSING RESULT ENUMS ====================
enum parse_result {
    PARSE_SUCCESS = 0,
    PARSE_ERROR_TRUNCATED = 1,
    PARSE_ERROR_INVALID_HEADER = 2,
    PARSE_ERROR_UNSUPPORTED_PROTOCOL = 3,
    PARSE_ERROR_CHECKSUM_FAIL = 4,
};

#endif