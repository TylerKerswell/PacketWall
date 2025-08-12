#include <stdlib.h>
#include <stdint.h>
#include "packet_typedefs.h"

#ifndef PARSER_H
#define PARSER_H

void parse_netfilter_packet(const packet_t *pkt, parsed_packet_t *parsed);


#endif // PARSER_H