#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <time.h>
#include <string.h>
#include <inttypes.h>
#include <arpa/inet.h>
#include "packet_typedefs.h"

enum parse_result parse_ipv4_packet();
enum parse_result parse_ipv6_packet();

void print_pcap_header(const pcap_hdr_t *hdr);
void print_pcap_record_header(const pcaprec_hdr_t *rec_hdr);

pcap_hdr_t global_header;

typedef struct stats_s {
    uint64_t packet_count;

    // layer 3 stats
    uint64_t ipv4;
    uint64_t ipv6;
    uint64_t otherl3;

    // layer 4 stats
    uint64_t tcp;
    uint64_t udp;
    uint64_t icmp;
    uint64_t quic;
    uint64_t otherl4;
} stats_t;

stats_t stats;

void print_bytes(const void *data, size_t length) {
    const uint8_t *bytes = (const uint8_t *)data;
    for (size_t i = 0; i < length; i++) {
        printf("%02X ", bytes[i]);
    }
    printf("\n");
}

void print_ethernet_header(const ethernet_hdr_t *hdr) {
    printf("Ethernet Header:\n");
    printf("  Destination MAC: %02X:%02X:%02X:%02X:%02X:%02X\n",
           hdr->dst_mac[0], hdr->dst_mac[1], hdr->dst_mac[2],
           hdr->dst_mac[3], hdr->dst_mac[4], hdr->dst_mac[5]);

    printf("  Source MAC: %02X:%02X:%02X:%02X:%02X:%02X\n",
           hdr->src_mac[0], hdr->src_mac[1], hdr->src_mac[2],
           hdr->src_mac[3], hdr->src_mac[4], hdr->src_mac[5]);

    printf("  Ethertype: 0x%04X\n", hdr->ethertype);
}

void printStats(const stats_t *s) {
    printf("Stats collected:\n");
    printf("Total Packets: %lu\n", s->packet_count);
    printf("IPv4: %lu\n", s->ipv4);
    printf("IPv6: %lu\n", s->ipv6);
    printf("Other L3: %lu\n", s->otherl3);
    printf("TCP: %lu\n", s->tcp);
    printf("UDP: %lu\n", s->udp);
    printf("ICMP: %lu\n", s->icmp);
    printf("QUIC: %lu\n", s->quic);
    if (s->quic > 0) {
        printf("QUIC is not fully supported yet, please use Wireshark for detailed analysis.\n");
    }
    printf("Other L4: %lu\n", s->otherl4);
}

// Parse layer 2 (Ethernet) and return info
layer2_info_t* parse_layer_2(packet_t packet, uint64_t *offset) {
    // alloc the general header
    layer2_info_t *l2_hdr = malloc(sizeof(layer2_info_t));
    
    // bounds check
    if (*offset + sizeof(ethernet_hdr_t) > packet.header.incl_len) {
        printf("Error: Not enough data for Ethernet header\n");
        return 0;
    }

    // copy header into general header
    memcpy(&l2_hdr->header.ethernet, &packet.data[*offset], sizeof(ethernet_hdr_t));
    *offset += sizeof(ethernet_hdr_t);
    
    // Convert from network byte order
    l2_hdr->header.ethernet.ethertype = ntohs(l2_hdr->header.ethernet.ethertype);

    // fill out metadata
    l2_hdr->type = ethernet;
    l2_hdr->header_len = sizeof(ethernet_hdr_t);
    l2_hdr->next_protocol = l2_hdr->header.ethernet.ethertype;
    
    return l2_hdr;
}

// Parse layer 3 (IP) and return info
layer3_info_t* parse_layer_3(packet_t packet, uint64_t *offset, enum layer_3_type type) {

    layer3_info_t *l3_hdr = malloc(sizeof(layer3_info_t));
    l3_hdr->type = type;


    if (type == IPv4) {
        
        if (*offset + sizeof(ipv4_hdr_t) > packet.header.incl_len) {
            printf("Error: Not enough data for IPv4 header\n");
            return 0;
        }
        
        stats.ipv4++;
        memcpy(&l3_hdr->header.ipv4, &packet.data[*offset], sizeof(ipv4_hdr_t));
        
        // fill out metadata
        // Calculate IPv4 header length
        l3_hdr->header_len = (l3_hdr->header.ipv4.version_ihl & 0x0F) * 4;
        *offset += l3_hdr->header_len;
        
        l3_hdr->next_protocol = l3_hdr->header.ipv4.protocol;
        l3_hdr->version = 4;

        memcpy(l3_hdr->src_addr, &l3_hdr->header.ipv4.src_ip, 4);
        memcpy(l3_hdr->dst_addr, &l3_hdr->header.ipv4.dst_ip, 4);

        return l3_hdr;
        
    } else if (type == IPv6) {
        
        if (*offset + sizeof(ipv6_hdr_t) > packet.header.incl_len) {
            printf("Error: Not enough data for IPv6 header\n");
            return 0;
        }
        
        stats.ipv6++;
        memcpy(&l3_hdr->header.ipv6, &packet.data[*offset], sizeof(ipv6_hdr_t));
        
        // fill out metadata
        l3_hdr->header_len = sizeof(ipv6_hdr_t);
        *offset += l3_hdr->header_len;
        
        l3_hdr->next_protocol = l3_hdr->header.ipv6.next_header;
        l3_hdr->version = 6;

        memcpy(&l3_hdr->src_addr, l3_hdr->header.ipv6.src_addr, 16);
        memcpy(&l3_hdr->dst_addr, l3_hdr->header.ipv6.dst_addr, 16);

        return l3_hdr;
        
    } else {
        printf("Encountered unusual L3 protocol: 0x%04X\n", type);
        stats.otherl3++;
        return NULL;
    }
}

// Parse layer 4 (TCP/UDP/QUIC/ICMP)
layer4_info_t* parse_layer_4(packet_t packet, uint64_t *offset, enum layer_4_type type) {

    layer4_info_t *l4_hdr = malloc(sizeof(layer4_info_t));

    if (!l4_hdr) {
        printf("Memory allocation failed for layer 4 header\n");
        return NULL;
    }

    memset(l4_hdr, 0, sizeof(layer4_info_t));
    l4_hdr->protocol = type;

    if (type == TCP) {

        if (*offset + sizeof(tcp_hdr_t) > packet.header.incl_len) {
            printf("Error: Not enough data for TCP header\n");
            free(l4_hdr);
            return NULL;
        }

        stats.tcp++;
        memcpy(&l4_hdr->header.tcp, &packet.data[*offset], sizeof(tcp_hdr_t));
        l4_hdr->header.tcp.src_port = ntohs(l4_hdr->header.tcp.src_port);
        l4_hdr->header.tcp.dst_port = ntohs(l4_hdr->header.tcp.dst_port);
        l4_hdr->header.tcp.seq_num = ntohl(l4_hdr->header.tcp.seq_num);
        l4_hdr->header.tcp.ack_num = ntohl(l4_hdr->header.tcp.ack_num);
        l4_hdr->header.tcp.window_size = ntohs(l4_hdr->header.tcp.window_size);
        l4_hdr->header.tcp.urgent_pointer = ntohs(l4_hdr->header.tcp.urgent_pointer);

        // fill out metadata
        l4_hdr->src_port = ntohs(l4_hdr->header.tcp.src_port);
        l4_hdr->dst_port = ntohs(l4_hdr->header.tcp.dst_port);
        l4_hdr->header_len = ((l4_hdr->header.tcp.data_offset_flags >> 12) & 0x0F) * 4;
        *offset += l4_hdr->header_len;

        return l4_hdr;
    } else if (type == UDP) {

        if (*offset + sizeof(udp_hdr_t) > packet.header.incl_len) {
            printf("Error: Not enough data for UDP header\n");
            free(l4_hdr);
            return NULL;
        }

        stats.udp++;
        memcpy(&l4_hdr->header.udp, &packet.data[*offset], sizeof(udp_hdr_t));

        // fill out metadata
        l4_hdr->src_port = ntohs(l4_hdr->header.udp.src_port);
        l4_hdr->dst_port = ntohs(l4_hdr->header.udp.dst_port);
        l4_hdr->header_len = sizeof(udp_hdr_t);
        l4_hdr->payload_len = ntohs(l4_hdr->header.udp.length) - l4_hdr->header_len;
        *offset += l4_hdr->header_len;

        return l4_hdr;
    } else if (type == ICMP) {

        if (*offset + sizeof(icmp_hdr_t) > packet.header.incl_len) {
            printf("Error: Not enough data for ICMP header\n");
            free(l4_hdr);
            return NULL;
        }

        stats.icmp++;
        memcpy(&l4_hdr->header.icmp, &packet.data[*offset], sizeof(icmp_hdr_t));
        l4_hdr->header_len = sizeof(icmp_hdr_t);
        *offset += l4_hdr->header_len;

        return l4_hdr;

    } else {
        printf("Encountered unusual L4 protocol: %u\n", type);
        stats.otherl4++;
        free(l4_hdr);
        return NULL;
    }
}

// Main packet parser function
int packet_parser(packet_t packet, packet_info_t *info) {

    // setup
    uint64_t offset = 0;

    // Parse Layer 2 (Ethernet)
    layer2_info_t *l2_hdr = parse_layer_2(packet, &offset);
    if (!l2_hdr) {
        return PARSE_ERROR_TRUNCATED;
    }
    uint16_t ethertype = l2_hdr->next_protocol;
    info->layer2 = l2_hdr;

    // Parse Layer 3 (IP)
    layer3_info_t *l3_hdr = parse_layer_3(packet, &offset, ethertype);
    if (!l3_hdr) {
        free(l2_hdr);
        return PARSE_ERROR_UNSUPPORTED_PROTOCOL;
    }
    uint8_t l4_protocol = l3_hdr->next_protocol;
    info->layer3 = l3_hdr;

    // Parse Layer 4 (TCP/UDP/ICMP)
    layer4_info_t *l4_hdr = parse_layer_4(packet, &offset, l4_protocol);
    if (!l4_hdr) {
        free(l2_hdr);
        free(l3_hdr);
        return PARSE_ERROR_UNSUPPORTED_PROTOCOL;
    }
    info->layer4 = l4_hdr;



    // Success, free allocated headers
    free(l2_hdr);
    free(l3_hdr);
    free(l4_hdr);

    return PARSE_SUCCESS;
}

// file was originally intended to be used with a pcap file
// but now it is used with firewall netfilter hooks
// so this main function is not used anymore
// Uncomment and modify as needed for testing with pcap files
// int main(int argc, char **argv) {
//     // Get pcap file and parse header
//     if (argc < 2) {
//         printf("Usage: ./parser <path to pcap file>\n");
//         return 1;
//     }

//     // Open file
//     FILE *pcap = fopen(argv[1], "rb");
//     if (pcap == NULL) {
//         printf("Error: Cannot open file %s\n", argv[1]);
//         return 2;
//     }

//     // Read global header
//     size_t bytes_read = fread(&global_header, 1, sizeof(pcap_hdr_t), pcap);
//     if (bytes_read != sizeof(pcap_hdr_t)) {
//         printf("Error reading PCAP header. Read %zu bytes\n", bytes_read);
//         fclose(pcap);
//         return 1;
//     }

//     print_pcap_header(&global_header);

//     // Check if this is Ethernet (link type 1)
//     if (global_header.network != 1) {
//         printf("Unsupported link layer protocol: %d (only Ethernet supported)\n", 
//                global_header.network);
//         fclose(pcap);
//         return 1;
//     }

//     // Initialize stats
//     memset(&stats, 0, sizeof(stats_t));
    
//     int packet_count = 0;
//     while (!feof(pcap)) {
//         packet_t packet;
        
//         // Read packet header
//         size_t read = fread(&packet.header, 1, sizeof(pcaprec_hdr_t), pcap);
//         if (read != sizeof(pcaprec_hdr_t)) {
//             if (read == 0) {
//                 break; // Normal end of file
//             }
//             printf("Incomplete packet header at packet %d\n", packet_count);
//             break;
//         }

//         // Allocate and read packet data
//         packet.data = malloc(packet.header.incl_len);
//         if (packet.data == NULL) {
//             printf("Memory allocation failed for packet %d\n", packet_count);
//             break;
//         }
        
//         read = fread(packet.data, 1, packet.header.incl_len, pcap);
//         if (read != packet.header.incl_len) {
//             printf("Incomplete packet data at packet %d\n", packet_count);
//             free(packet.data);
//             break;
//         }

//         packet_info_t info;
//         memset(&info, 0, sizeof(packet_info_t));
//         info.layer2 = NULL;
//         info.layer3 = NULL;
//         info.layer4 = NULL;

//         // Parse the packet
//         int status = packet_parser(packet, &info);
//         if (status != PARSE_SUCCESS) {
//             printf("Parser error for packet %d: %d\n", packet_count, status);
//         }

//         // teardown
//         free(info.layer2);
//         free(info.layer3);
//         free(info.layer4);
//         free(packet.data);
//         packet_count++;
//         stats.packet_count++;
//     }

//     printf("Processed %d packets\n", packet_count);
//     printStats(&stats);

//     fclose(pcap);
//     printStats(&stats);
//     return 0;
// }

// Utility functions
void print_pcap_header(const pcap_hdr_t *hdr) {
    printf("PCAP Global Header:\n");
    printf("  Magic Number: 0x%X\n", hdr->magic_number);
    printf("  Version: %d.%d\n", hdr->version_major, hdr->version_minor);
    printf("  Timezone Offset: %d\n", hdr->thiszone);
    printf("  Sigfigs: %d\n", hdr->sigfigs);
    printf("  Snap Length: %d bytes\n", hdr->snaplen);
    printf("  Network: %d\n", hdr->network);
}

void print_pcap_record_header(const pcaprec_hdr_t *rec_hdr) {
    printf("PCAP Packet Header:\n");
    printf("  Timestamp: %d.%06d sec\n", rec_hdr->ts_sec, rec_hdr->ts_usec);
    printf("  Captured Length: %d bytes\n", rec_hdr->incl_len);
    printf("  Original Length: %d bytes\n", rec_hdr->orig_len);
}



void parse_netfilter_packet(const packet_t *pkt, parsed_packet_t *parsed) {
    memset(parsed, 0, sizeof(parsed_packet_t));
    parsed->raw_data = pkt->data;
    parsed->total_len = pkt->header.incl_len;
    parsed->captured_len = pkt->header.orig_len;

    // Start at offset 0
    uint64_t offset = 0;
    uint8_t version = pkt->data[0] >> 4;

    // Choose protocol (IPv4 or IPv6)
    if (version == 4) {
        // IPv4
        parsed->layer3.type = IPv4;
        layer3_info_t *l3 = parse_layer_3(*pkt, &offset, IPv4);
        if (l3) {
            parsed->layer3 = *l3;
            parsed->layers_parsed |= (1 << 1); // L3 parsed
        }
    } else if (version == 6) {
        // IPv6
        parsed->layer3.type = IPv6;
        layer3_info_t *l3 = parse_layer_3(*pkt, &offset, IPv6);
        if (l3) {
            parsed->layer3 = *l3;
            parsed->layers_parsed |= (1 << 1); // L3 parsed
        }
    } else {
        parsed->parse_errors |= PARSE_ERROR_UNSUPPORTED_PROTOCOL;
        return;
    }

    // Parse layer 4
    enum layer_4_type l4_type = parsed->layer3.next_protocol;
    layer4_info_t *l4 = parse_layer_4(*pkt, &offset, l4_type);
    if (l4) {
        parsed->layer4 = *l4;
        parsed->layers_parsed |= (1 << 2); // L4 parsed
        free(l4);
    }

    // Payload info
    if (offset < pkt->header.incl_len) {
        parsed->payload = pkt->data + offset;
        parsed->payload_offset = offset;
        parsed->payload_len = pkt->header.incl_len - offset;
    }
}
