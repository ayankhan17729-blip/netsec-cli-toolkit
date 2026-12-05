#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

/*
 * subnet_helper.c
 * Simple IPv4 CIDR subnet calculator in C.
 * Usage: subnet_helper <ipv4_address> <cidr_prefix>
 * Example: subnet_helper 192.168.1.10 24
 */

static int parse_ipv4(const char *str, uint32_t *out_ip) {
    unsigned int a, b, c, d;
    char extra;
    if (sscanf(str, "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) != 4) {
        return 0;
    }
    if (a > 255 || b > 255 || c > 255 || d > 255) {
        return 0;
    }
    *out_ip = ((uint32_t)a << 24) | ((uint32_t)b << 16) | ((uint32_t)c << 8) | (uint32_t)d;
    return 1;
}

static void print_ipv4(const char *label, uint32_t ip) {
    printf("%-15s: %u.%u.%u.%u\n",
           label,
           (ip >> 24) & 0xFFu,
           (ip >> 16) & 0xFFu,
           (ip >> 8) & 0xFFu,
           ip & 0xFFu);
}

int main(int argc, char *argv[]) {
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <ipv4_address> <cidr_prefix 0..32>\n", argv[0]);
        return 1;
    }

    uint32_t ip = 0;
    if (!parse_ipv4(argv[1], &ip)) {
        fprintf(stderr, "Error: Invalid IPv4 address '%s'.\n", argv[1]);
        return 1;
    }

    char *endptr = NULL;
    long prefix = strtol(argv[2], &endptr, 10);
    if (*argv[2] == '\0' || *endptr != '\0' || prefix < 0 || prefix > 32) {
        fprintf(stderr, "Error: CIDR prefix must be an integer between 0 and 32.\n");
        return 1;
    }

    uint32_t mask = (prefix == 0) ? 0u : (0xFFFFFFFFu << (32 - prefix));
    uint32_t network = ip & mask;
    uint32_t broadcast = network | (~mask);

    printf("IPv4 Address   : %s/%ld\n", argv[1], prefix);
    print_ipv4("Subnet Mask", mask);
    print_ipv4("Network Addr", network);
    print_ipv4("Broadcast Addr", broadcast);

    if (prefix <= 30) {
        uint64_t usable = (1ULL << (32 - prefix)) - 2ULL;
        print_ipv4("First Usable", network + 1u);
        print_ipv4("Last Usable", broadcast - 1u);
        printf("Usable Hosts   : %llu\n", (unsigned long long)usable);
    } else if (prefix == 31) {
        printf("Usable Hosts   : 2 (RFC 3021 point-to-point)\n");
    } else {
        print_ipv4("Single Host", network);
        printf("Usable Hosts   : 1\n");
    }

    return 0;
}
