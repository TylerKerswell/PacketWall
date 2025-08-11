#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <time.h>
#include "parser.h"
#include "packet_typedefs.h"
#include "filter.h"
#include <arpa/inet.h>
#include <libnetfilter_queue/libnetfilter_queue.h>
#include <linux/netfilter.h>



void dump_printer(const parsed_packet_t *parsed);
static void tcp_flags_to_str(uint16_t flags, char *out, size_t outlen);

int cb(struct nfq_q_handle *qh, struct nfgenmsg *nfmsg, struct nfq_data *nfa, void *data) {
    struct nfqnl_msg_packet_hdr *ph = nfq_get_msg_packet_hdr(nfa);
    uint32_t id = 0;
    if (ph) id = ntohl(ph->packet_id);

    uint8_t *payload;
    int payload_len = nfq_get_payload(nfa, &payload);
    printf("Captured packet of size %d bytes\n", payload_len);

    packet_t pkt;
    pkt.data = payload;
    pkt.header.incl_len = payload_len;
    pkt.header.orig_len = payload_len;
    pkt.header.ts_sec = time(NULL);
    pkt.header.ts_usec = 0; // Not used

    parsed_packet_t parsed;
    parse_netfilter_packet(&pkt, &parsed);

    // tcpdump
    dump_printer(&parsed);

    // filter the packet
    int verdict = filter(&parsed);

    if (verdict == NF_ACCEPT) {
        printf("Packet ACCEPTED\n");
    } else if (verdict == NF_DROP) {
        printf("Packet DROPPED\n");
    } else {
        printf("Packet verdict unknown, accepting by default\n");
        verdict = NF_ACCEPT;
    }

    return nfq_set_verdict(qh, id, verdict, 0, NULL);
}

// this function mimics tcpdump
void dump_printer(const parsed_packet_t *parsed) {
    // Get timestamp
    struct timeval tv;
    struct tm tm_info;
    char time_str[32];
    gettimeofday(&tv, NULL);
    localtime_r(&tv.tv_sec, &tm_info);
    strftime(time_str, sizeof(time_str), "%H:%M:%S", &tm_info);

    // grab addr
    char src[INET6_ADDRSTRLEN] = "?", dst[INET6_ADDRSTRLEN] = "?";
    if (parsed->layer3.type == IPv4) {
        inet_ntop(AF_INET, parsed->layer3.src_addr, src, sizeof(src));
        inet_ntop(AF_INET, parsed->layer3.dst_addr, dst, sizeof(dst));
    } else if (parsed->layer3.type == IPv6) {
        inet_ntop(AF_INET6, parsed->layer3.src_addr, src, sizeof(src));
        inet_ntop(AF_INET6, parsed->layer3.dst_addr, dst, sizeof(dst));
    }

    // Protocol-specific
    if (parsed->layer4.protocol == TCP) {
        uint16_t sport = parsed->layer4.src_port;
        uint16_t dport = parsed->layer4.dst_port;
        uint16_t tcp_flags = parsed->layer4.header.tcp.data_offset_flags & 0x01FF;
        char flag_str[16];
        tcp_flags_to_str(tcp_flags, flag_str, sizeof(flag_str));
        uint32_t seq = ntohl(parsed->layer4.header.tcp.seq_num);
        uint32_t ack = ntohl(parsed->layer4.header.tcp.ack_num);

        printf("%s.%06ld IP %s:%u > %s:%u: Flags [%s], seq %u, ack %u, win %u, len %u\n",
            time_str, (long)tv.tv_usec,
            src, sport, dst, dport,
            flag_str,
            seq,
            ack,
            ntohs(parsed->layer4.header.tcp.window_size),
            parsed->payload_len
        );
    } else if (parsed->layer4.protocol == UDP) {
        uint16_t sport = parsed->layer4.src_port;
        uint16_t dport = parsed->layer4.dst_port;
        printf("%s.%06ld IP %s:%u > %s:%u: UDP, len %u\n",
            time_str, (long)tv.tv_usec,
            src, sport, dst, dport,
            parsed->payload_len
        );
    } else if (parsed->layer4.protocol == ICMP) {
        printf("%s.%06ld IP %s > %s: ICMP, len %u\n",
            time_str, (long)tv.tv_usec,
            src, dst,
            parsed->payload_len
        );
    } else {
        printf("%s.%06ld IP%s %s > %s: proto %u, len %u\n",
            time_str, (long)tv.tv_usec,
            (parsed->layer3.type == IPv6) ? "6" : "",
            src, dst,
            parsed->layer4.protocol,
            parsed->payload_len
        );
    }
}




int main() {
    struct nfq_handle *h;
    struct nfq_q_handle *qh;
    int fd, rv;
    char buf[4096] __attribute__ ((aligned));

    printf("Loading configurations...\n");
    if (!filter_init()) {
        printf("Failed to initialize filter\n");
        return 1;
    }

    printf("Starting NFQUEUE sniffer...\n");

    h = nfq_open();
    if (!h) {
        printf("Error during nfq_open()\n");
        exit(1);
    }

    if (nfq_unbind_pf(h, AF_INET) < 0) {
        // Might fail if nothing is bound; not fatal
    }
    if (nfq_unbind_pf(h, AF_INET6) < 0) {
        // Might fail if nothing is bound; not fatal
    }

    printf("Binding to NF_INET...\n");

    if (nfq_bind_pf(h, AF_INET) < 0) {
        printf("Error during nfq_bind_pf()\n");
        nfq_close(h);
        exit(1);
    }

    printf("Binding to NF_INET6...\n");

    if (nfq_bind_pf(h, AF_INET6) < 0) {
        printf("Error during nfq_bind_pf() for IPv6\n");
        nfq_close(h);
        exit(1);
    }

    printf("Creating queue...\n");

    qh = nfq_create_queue(h, 0, &cb, NULL);
    if (!qh) {
        printf("Error during nfq_create_queue()\n");
        nfq_close(h);
        exit(1);
    }

    printf("Setting packet copy mode...\n");

    if (nfq_set_mode(qh, NFQNL_COPY_PACKET, 0xffff) < 0) {
        printf("Can't set packet_copy mode\n");
        nfq_destroy_queue(qh);
        nfq_close(h);
        exit(1);
    }

    printf("Getting file descriptor...\n");

    fd = nfq_fd(h);

    printf("Waiting for packets...\n");
    while ((rv = recv(fd, buf, sizeof(buf), 0)) && rv >= 0) {
        nfq_handle_packet(h, buf, rv);
    }

    printf("Error receiving packets: %d\n", rv);

    nfq_destroy_queue(qh);
    nfq_close(h);

    return 0;
}



// Helper to pretty-print TCP flags
static void tcp_flags_to_str(uint16_t flags, char *out, size_t outlen) {
    int pos = 0;
    if (flags & 0x080) out[pos++] = 'C'; // CWR
    if (flags & 0x040) out[pos++] = 'E'; // ECE
    if (flags & 0x020) out[pos++] = 'U'; // URG
    if (flags & 0x010) out[pos++] = 'A'; // ACK
    if (flags & 0x008) out[pos++] = 'P'; // PSH
    if (flags & 0x004) out[pos++] = 'R'; // RST
    if (flags & 0x002) out[pos++] = 'S'; // SYN
    if (flags & 0x001) out[pos++] = 'F'; // FIN
    out[pos] = '\0';
}
