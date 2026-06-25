#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/icmp.h>
#include <linux/ipv6.h>
#include <linux/icmpv6.h>
#include <linux/in.h>

#ifndef SEC
#define SEC(NAME) __attribute__((section(NAME), used))
#endif

#ifndef bpf_htons
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define bpf_htons(x) __builtin_bswap16(x)
#elif __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define bpf_htons(x) (x)
#else
#define bpf_htons(x) __builtin_bswap16(x)
#endif
#endif

// Definir una estructura ICMPv6 sin entrar en conflicto con las macros del sistema
struct custom_icmpv6hdr {
    __u8 icmp6_type;      // ICMPv6 type
    __u8 icmp6_code;      // ICMPv6 code
    __sum16 icmp6_cksum;  // ICMPv6 checksum
    union {
        __u32 icmp6_custom_identifier;
        __u32 icmp6_custom_reserved;
    };
    __u32 icmp6_custom_sequence;
};

// Función para recalcular el checksum de forma incremental (RFC 1071)
static __always_inline void update_csum(__sum16 *csum, __be16 old_val, __be16 new_val) {
    __u32 new_csum = (~*csum & 0xffff) + (~old_val & 0xffff) + new_val;
    new_csum = (new_csum & 0xffff) + (new_csum >> 16);
    new_csum = (new_csum & 0xffff) + (new_csum >> 16);
    *csum = ~new_csum;
}

// Función para intercambiar las direcciones MAC
static __always_inline void swap_mac(struct ethhdr *eth) {
    __u8 tmp[ETH_ALEN];
    __builtin_memcpy(tmp, eth->h_source, ETH_ALEN);
    __builtin_memcpy(eth->h_source, eth->h_dest, ETH_ALEN);
    __builtin_memcpy(eth->h_dest, tmp, ETH_ALEN);
}

SEC("xdp")
int xdp_icmp_echo(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return XDP_PASS;

    // Procesar IPv4
    if (eth->h_proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = (struct iphdr *)(eth + 1);
        if ((void *)(ip + 1) > data_end) return XDP_PASS;

        if (ip->protocol == IPPROTO_ICMP) {
            // Asumo que no hay opciones IP para mantener contento al validador eBPF
            struct icmphdr *icmp = (struct icmphdr *)(ip + 1);
            if ((void *)(icmp + 1) > data_end) return XDP_PASS;

            if (icmp->type == ICMP_ECHO) {
                // Intercambio de MAC
                swap_mac(eth);

                // Intercambio de IPs
                __be32 tmp_ip = ip->saddr;
                ip->saddr = ip->daddr;
                ip->daddr = tmp_ip;

                // Modificar tipo y actualizar checksum de la cabecera ICMP
                __be16 old_type = *(__be16 *)icmp;
                icmp->type = ICMP_ECHOREPLY;
                __be16 new_type = *(__be16 *)icmp;
                
                update_csum(&icmp->checksum, old_type, new_type);

                return XDP_TX;
            }
        }
    } 
    // Procesar IPv6
    else if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ipv6 = (struct ipv6hdr *)(eth + 1);
        if ((void *)(ipv6 + 1) > data_end) return XDP_PASS;

        if (ipv6->nexthdr == IPPROTO_ICMPV6) {
            struct custom_icmpv6hdr *icmpv6 = (struct custom_icmpv6hdr *)(ipv6 + 1);
            if ((void *)(icmpv6 + 1) > data_end) return XDP_PASS;

            if (icmpv6->icmp6_type == ICMPV6_ECHO_REQUEST) {
                // Intercambio de MAC
                swap_mac(eth);

                // Intercambiar IPs
                struct in6_addr tmp_ip6;
                __builtin_memcpy(&tmp_ip6, &ipv6->saddr, sizeof(ipv6->saddr));
                __builtin_memcpy(&ipv6->saddr, &ipv6->daddr, sizeof(ipv6->saddr));
                __builtin_memcpy(&ipv6->daddr, &tmp_ip6, sizeof(ipv6->saddr));

                // Cambiar tipo y actualizar checksum de la cabecera ICMPv6
                __be16 old_type = *(__be16 *)icmpv6;
                icmpv6->icmp6_type = ICMPV6_ECHO_REPLY;
                __be16 new_type = *(__be16 *)icmpv6;

                update_csum(&icmpv6->icmp6_cksum, old_type, new_type);

                return XDP_TX;
            }
        }
    }

    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
