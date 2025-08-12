#include "filter.h"
#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <netinet/in.h>
#include <linux/netfilter.h>
#include <arpa/inet.h>


#define MAX_FILTER_ENTRIES 1024
#define MAX_TCP_PORT_RULES 1024
#define MAX_UDP_PORT_RULES 1024


typedef struct {
    int family; // AF_INET or AF_INET6
    uint8_t prefixlen;
    union {
        uint32_t v4;
        struct in6_addr v6; // this is what inet_pton expects
    } addr;
} ip_addr_t;

ip_addr_t *ip_filter_list[MAX_FILTER_ENTRIES];
size_t ip_filter_count = 0;

typedef enum { 
    DIR_EITHER = 0,
    DIR_SRC = 1,
    DIR_DST = 2
} port_dir_t;

typedef struct {
    enum layer_4_type protocol; // TCP or UDP
    uint16_t start;
    uint16_t end;
    port_dir_t dir;
} port_rule_t;

static port_rule_t tcp_rules[MAX_TCP_PORT_RULES];
static size_t tcp_rule_count = 0;

static port_rule_t udp_rules[MAX_UDP_PORT_RULES];
static size_t udp_rule_count = 0;


char *trim_space(char *str) {
    while (isspace((unsigned char)*str)) str++;
    if (*str == '\0') return str; // all whitespace -> empty

    char *end = str + strlen(str) - 1;
    while (end > str && isspace((unsigned char)*end)) end--;
    end[1] = '\0';
    return str;
}

void strip_inline_comment(char *s) {
    char *h = strchr(s, '#');
    if (h) *h = '\0';
}

// parses a char line into a cidr ip addr
int parse_cidr(char *line, ip_addr_t *out) {

    // grab slash, if none exists then this is invalid cidr addr
    const char *slash = strchr(line, '/');
    if (!slash) return 0;

    // allocate correct size for addr to pass into inet_pton
    char addrstr[INET6_ADDRSTRLEN + 1];
    size_t addr_len = (size_t)(slash - line);
    if (addr_len == 0 || addr_len > INET6_ADDRSTRLEN) return 0;
    memcpy(addrstr, line, addr_len);
    addrstr[addr_len] = '\0';

    // get prefix length for ip_addr_t
    char *endptr;
    long prefix_len = strtol(slash + 1, &endptr, 10);
    out->prefixlen = (uint8_t)prefix_len;

    uint32_t v4;
    int err = inet_pton(AF_INET, addrstr, &v4);
    if (err == 1) {
        out->family = AF_INET;
        out->addr.v4 = v4;
        return 0;
    }

    struct in6_addr v6;
    err = inet_pton(AF_INET6, addrstr, &v6);
    if (err == 1) {
        out->family = AF_INET6;
        out->addr.v6 = v6;
        return 0;
    }

    return 1;
}

int parse_port_rule(char *line, port_rule_t *out) {

    uint32_t p1, p2;
    char proto[8], dir[8];

    // Match: "<proto> <dir> <start>-<end>"
    if (sscanf(line, "%7s %7s %d-%d", proto, dir, &p1, &p2) == 4) {

        // convert to lowercase
        for(int i = 0; proto[i]; i++) proto[i] = tolower(proto[i]);
        for(int i = 0; dir[i]; i++) dir[i] = tolower(dir[i]);

        // grab protocol
        if (strcmp(proto, "tcp") == 0) out->protocol = TCP;
        else if (strcmp(proto, "udp") == 0) out->protocol = UDP;
        else return 1;

        // grab direction
        if (strcmp(dir, "sport") == 0) out->dir = DIR_SRC;
        else if (strcmp(dir, "dport") == 0) out->dir = DIR_DST;
        else if (strcmp(dir, "port") == 0) out->dir = DIR_EITHER;
        else return 1;

        // check bounds
        if (p1 < 1 || p1 > 65535 || p2 < 1 || p2 > 65535 || p1 > p2) return 1;

        out->start = (uint16_t)p1;
        out->end = (uint16_t)p2;
        return 0;
    }

    // Match: "<proto> <dir> <port>"
    if (sscanf(line, "%7s %7s %d", proto, dir, &p1) == 3) {

        // convert to lowercase
        for(int i = 0; proto[i]; i++) proto[i] = tolower(proto[i]);
        for(int i = 0; dir[i]; i++) dir[i] = tolower(dir[i]);

        // grab protocol
        if (strcmp(proto, "tcp") == 0) out->protocol = TCP;
        else if (strcmp(proto, "udp") == 0) out->protocol = UDP;
        else return 1;

        // grab direction
        if (strcmp(dir, "sport") == 0) out->dir = DIR_SRC;
        else if (strcmp(dir, "dport") == 0) out->dir = DIR_DST;
        else if (strcmp(dir, "port") == 0) out->dir = DIR_EITHER;
        else return 1;

        // check bounds
        if (p1 < 1 || p1 > 65535) return 1;

        out->start = out->end = (uint16_t)p1;
        return 0;
    }
    return 1; // invalid format
}



int filter_init() {

    // open file
    FILE *f = fopen(IP_FILE, "r");
    if (f == NULL) {
        printf("Error opening filter file\n");
        return 0;
    }

    ip_filter_count = 0;

    char line[512];
    size_t n = 0;

    // grab each line, parse, then add to list
    while (fgets(line, sizeof(line), f)) {
        n++;

        // comment support
        strip_inline_comment(line);

        // trim whitespace
        char *trimmed = trim_space(line);
        if (strlen(trimmed) == 0 || trimmed[0] == '#') continue;

        // parse CIDR
        ip_addr_t *addr = malloc(sizeof(ip_addr_t));
        if (addr == NULL) {
            printf("Memory allocation failed for filter entry at line %zu\n", n);
            fclose(f);
            return 0;
        }
        
        int err = parse_cidr(trimmed, addr);
        if (err) {
            printf("Invalid CIDR at line %zu: %s\n", n, trimmed);
            fclose(f);
            return 0;
        }

        if (ip_filter_count >= MAX_FILTER_ENTRIES) {
            printf("Too many entries in filter file (max %d)\n", MAX_FILTER_ENTRIES);
            fclose(f);
            return 0;
        }

        ip_filter_list[ip_filter_count] = addr;
        ip_filter_count++;
    }

    fclose(f);

    // now we do the same for port rules
    f = fopen(PORT_FILE, "r");
    if (f == NULL) { 
        printf("Error opening port filter file\n");
        return 0;
    }
    tcp_rule_count = 0;
    udp_rule_count = 0;
    n = 0;

    // ---------------------------------------------

    while (fgets(line, sizeof(line), f)) {
        n++;

        // comment support
        strip_inline_comment(line);

        // trim whitespace
        char *trimmed = trim_space(line);
        if (strlen(trimmed) == 0 || trimmed[0] == '#') continue;


        // parse a rule
        port_rule_t r;
        int err = parse_port_rule(trimmed, &r);
        if (err) {
            printf("Invalid port rule at %s line %zu: %s\n", PORT_FILE, n, trimmed);
            fclose(f);
            return 0;
        }

        // add to correct list
        if (r.protocol == TCP) {
            if (tcp_rule_count >= MAX_TCP_PORT_RULES) {
                printf("Too many TCP port rules (max %d)\n", MAX_TCP_PORT_RULES);
                fclose(f);
                return 0;
            }

            tcp_rules[tcp_rule_count] = r;
            tcp_rule_count++;

        } else {
            if (udp_rule_count >= MAX_UDP_PORT_RULES) {
                printf("Too many UDP port rules (max %d)\n", MAX_UDP_PORT_RULES);
                fclose(f);
                return 0;
            }

            udp_rules[udp_rule_count] = r;
            udp_rule_count++;
        }
    }

    fclose(f);

    return 1;
}

// returns 1 if match, 0 if no match in ip_filter_list
int matchipv4(uint32_t ip) {
    // run through list and check
    for (size_t i = 0; i < ip_filter_count; i++) {
        if (ip_filter_list[i]->family != AF_INET) continue;
        
        // create mask based on prefix length
        uint32_t mask = (0xFFFFFFFF << (32 - ip_filter_list[i]->prefixlen)) & 0xFFFFFFFF;

        if ((ip & mask) == (ntohl(ip_filter_list[i]->addr.v4) & mask)) return 1;
    }
    return 0;
}

// returns 1 if match, 0 if no match in ip_filter_list
int matchipv6(struct in6_addr ip) {
    // this would be easier with a 128 bit computer, but we only have 64 in this age
    for (size_t i = 0; i < ip_filter_count; i++) {
        if (ip_filter_list[i]->family != AF_INET6) continue;

        uint8_t *a = ip.s6_addr;
        uint8_t *p = ip_filter_list[i]->addr.v6.s6_addr;
        uint8_t length = ip_filter_list[i]->prefixlen;

        uint8_t full = length / 8;
        uint8_t remaining  = length % 8;

        // Compare full bytes
        if (full && memcmp(a, p, full) != 0) continue;

        // Compare the top bits of the last byte
        uint8_t mask = (uint8_t)(0xFFu << (8 - remaining));
        if ((a[full] & mask) == (p[full] & mask))return 1;
    }
    return 0;
}


// assuming parsed has been returned from parser
// returns NF_ACCEPT or NF_DROP based on rules and packet contents
int filter(parsed_packet_t *parsed) {

    uint8_t decision = NF_ACCEPT;

    // ip address filtering
    if (parsed->layer3.type == IPv4) {
        if (matchipv4(*(uint32_t *)parsed->layer3.src_addr)) {
            decision = NF_DROP;
        }
    } else if (parsed->layer3.type == IPv6) {
        if (matchipv6(*(struct in6_addr *)parsed->layer3.src_addr)){ 
            decision = NF_DROP;
        }
    }

    // port filtering
    if (parsed->layer4.protocol == TCP) {
        uint16_t sport = parsed->layer4.src_port;
        uint16_t dport = parsed->layer4.dst_port;

        // check against all rules
        for (size_t i = 0; i < tcp_rule_count; i++) {
            const port_rule_t *r = &tcp_rules[i];

            // start and end are inclusive
            int src_hit = (r->dir == DIR_SRC  || r->dir == DIR_EITHER) && (sport >= r->start && sport <= r->end);
            int dst_hit = (r->dir == DIR_DST  || r->dir == DIR_EITHER) && (dport >= r->start && dport <= r->end);

            if (src_hit || dst_hit) decision = NF_DROP;
        }
    } else if (parsed->layer4.protocol == UDP) {
        // now do the same for udp
        uint16_t sport = parsed->layer4.src_port;
        uint16_t dport = parsed->layer4.dst_port;

        // check against all rules
        for (size_t i = 0; i < udp_rule_count; ++i) {
            const port_rule_t *r = &udp_rules[i];

            int src_hits = (r->dir == DIR_SRC  || r->dir == DIR_EITHER) && (sport >= r->start && sport <= r->end);
            int dst_hits = (r->dir == DIR_DST  || r->dir == DIR_EITHER) && (dport >= r->start && dport <= r->end);

            if (src_hits || dst_hits) decision = NF_DROP;
        }
    }

    return decision; // default allow
}