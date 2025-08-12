#include <stdint.h>
#include <netinet/in.h>
#include "packet_typedefs.h"


#ifndef FILTER_H
#define FILTER_H

#define IP_FILE "../configurations/IpBlockList.txt"
#define PORT_FILE "../configurations/PortBlockList.txt"

// initalizes the filter by loading confiugurations
int filter_init();

// returns NF_ACCEPT or NF_DROP
int filter(parsed_packet_t *parsed);


#endif // FILTER_H