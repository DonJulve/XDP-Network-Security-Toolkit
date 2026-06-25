#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/if_arp.h>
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
#define bpf_htonl(x) __builtin_bswap32(x)
#elif __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define bpf_htons(x) (x)
#define bpf_htonl(x) (x)
#else
#define bpf_htons(x) __builtin_bswap16(x)
#define bpf_htonl(x) __builtin_bswap32(x)
#endif
#endif

// -----------------------------------------------------------
// CONFIGURACIÓN DEL HONEYPOT
// -----------------------------------------------------------

// La dirección MAC falsa que la maquina anunciará para los fantasmas.
static const __u8 ghost_mac[ETH_ALEN] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};

// Dirección IP del Router a excluir (para no tirar la red entera)
// Formato: 192.168.1.1 -> 0xC0A80101 en Hexadecimal
#define ROUTER_IP 0xC0A80101 

// -----------------------------------------------------------
// ESTRUCTURAS Y HELPERS
// -----------------------------------------------------------

struct arp_ipv4 {
    unsigned char ar_sha[ETH_ALEN]; /* sender hardware address */
    __be32 ar_sip;                  /* sender IP address */
    unsigned char ar_tha[ETH_ALEN]; /* target hardware address */
    __be32 ar_tip;                  /* target IP address */
} __attribute__((packed));

struct custom_icmpv6hdr {
    __u8 icmp6_type;
    __u8 icmp6_code;
    __sum16 icmp6_cksum;
    union {
        __u32 icmp6_custom_identifier;
        __u32 icmp6_custom_reserved;
    };
    __u32 icmp6_custom_sequence;
};

static __always_inline void update_csum(__sum16 *csum, __be16 old_val, __be16 new_val) {
    __u32 new_csum = (~*csum & 0xffff) + (~old_val & 0xffff) + new_val;
    new_csum = (new_csum & 0xffff) + (new_csum >> 16);
    new_csum = (new_csum & 0xffff) + (new_csum >> 16);
    *csum = ~new_csum;
}

static __always_inline void swap_mac(struct ethhdr *eth) {
    __u8 tmp[ETH_ALEN];
    __builtin_memcpy(tmp, eth->h_source, ETH_ALEN);
    __builtin_memcpy(eth->h_source, eth->h_dest, ETH_ALEN);
    __builtin_memcpy(eth->h_dest, tmp, ETH_ALEN);
}

SEC("xdp")
int xdp_ghost_network(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return XDP_PASS;

    if (eth->h_proto == bpf_htons(ETH_P_ARP)) {
        struct arphdr *arp = (struct arphdr *)(eth + 1);
        if ((void *)(arp + 1) > data_end) return XDP_PASS;

        struct arp_ipv4 *arp_payload = (struct arp_ipv4 *)(arp + 1);
        if ((void *)(arp_payload + 1) > data_end) return XDP_PASS;

        // Si es una petición ARP 
        if (arp->ar_op == bpf_htons(ARPOP_REQUEST) && 
            arp->ar_hrd == bpf_htons(ARPHRD_ETHER) && 
            arp->ar_pro == bpf_htons(ETH_P_IP)) {
            
            // Protección: No suplantar al router (Gateway)
            if (bpf_htonl(arp_payload->ar_tip) == ROUTER_IP) {
                return XDP_PASS;
            }

            // Cambiar a Respuesta ARP
            arp->ar_op = bpf_htons(ARPOP_REPLY);

            // La respuesta va dirigida a la MAC del que preguntó
            __builtin_memcpy(eth->h_dest, eth->h_source, ETH_ALEN);
            // El origen de la respuesta es MAC fantasma
            __builtin_memcpy(eth->h_source, ghost_mac, ETH_ALEN);

            // Intercambiar datos en el payload del ARP
            __be32 target_ip_asked = arp_payload->ar_tip;
            __be32 sender_ip_asking = arp_payload->ar_sip;

            __builtin_memcpy(arp_payload->ar_tha, arp_payload->ar_sha, ETH_ALEN);
            arp_payload->ar_tip = sender_ip_asking;

            __builtin_memcpy(arp_payload->ar_sha, ghost_mac, ETH_ALEN);
            arp_payload->ar_sip = target_ip_asked;

            return XDP_TX;
        }
    }

    else if (eth->h_proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = (struct iphdr *)(eth + 1);
        if ((void *)(ip + 1) > data_end) return XDP_PASS;

        if (ip->protocol == IPPROTO_ICMP) {
            struct icmphdr *icmp = (struct icmphdr *)(ip + 1);
            if ((void *)(icmp + 1) > data_end) return XDP_PASS;

            if (icmp->type == ICMP_ECHO) {
                swap_mac(eth);

                __be32 tmp_ip = ip->saddr;
                ip->saddr = ip->daddr;
                ip->daddr = tmp_ip;

                __be16 old_type = *(__be16 *)icmp;
                icmp->type = ICMP_ECHOREPLY;
                __be16 new_type = *(__be16 *)icmp;
                
                update_csum(&icmp->checksum, old_type, new_type);
                return XDP_TX;
            }
        }
    } 
    
    else if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ipv6 = (struct ipv6hdr *)(eth + 1);
        if ((void *)(ipv6 + 1) > data_end) return XDP_PASS;

        if (ipv6->nexthdr == IPPROTO_ICMPV6) {
            struct custom_icmpv6hdr *icmpv6 = (struct custom_icmpv6hdr *)(ipv6 + 1);
            if ((void *)(icmpv6 + 1) > data_end) return XDP_PASS;

            if (icmpv6->icmp6_type == ICMPV6_ECHO_REQUEST) {
                swap_mac(eth);

                struct in6_addr tmp_ip6;
                __builtin_memcpy(&tmp_ip6, &ipv6->saddr, sizeof(ipv6->saddr));
                __builtin_memcpy(&ipv6->saddr, &ipv6->daddr, sizeof(ipv6->saddr));
                __builtin_memcpy(&ipv6->daddr, &tmp_ip6, sizeof(ipv6->saddr));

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
