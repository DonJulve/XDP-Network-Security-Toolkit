#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/in.h>

#ifndef SEC
#define SEC(NAME) __attribute__((section(NAME), used))
#endif

#ifndef bpf_htons
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define bpf_htons(x) __builtin_bswap16(x)
#define bpf_htonl(x) __builtin_bswap32(x)
#define bpf_ntohl(x) __builtin_bswap32(x)
#elif __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define bpf_htons(x) (x)
#define bpf_htonl(x) (x)
#define bpf_ntohl(x) (x)
#else
#define bpf_htons(x) __builtin_bswap16(x)
#define bpf_htonl(x) __builtin_bswap32(x)
#define bpf_ntohl(x) __builtin_bswap32(x)
#endif
#endif

// Helper para actualizar el checksum (16 bits)
static __always_inline void update_csum(__sum16 *csum, __be16 old_val, __be16 new_val) {
    __u32 new_csum = (~*csum & 0xffff) + (~old_val & 0xffff) + new_val;
    new_csum = (new_csum & 0xffff) + (new_csum >> 16);
    new_csum = (new_csum & 0xffff) + (new_csum >> 16);
    *csum = ~new_csum;
}

// Helper para actualizar el checksum (32 bits)
static __always_inline void update_csum_32(__sum16 *csum, __be32 old_val, __be32 new_val) {
    update_csum(csum, old_val & 0xffff, new_val & 0xffff);
    update_csum(csum, old_val >> 16, new_val >> 16);
}

// Función para intercambiar las direcciones MAC
static __always_inline void swap_mac(struct ethhdr *eth) {
    __u8 tmp[ETH_ALEN];
    __builtin_memcpy(tmp, eth->h_source, ETH_ALEN);
    __builtin_memcpy(eth->h_source, eth->h_dest, ETH_ALEN);
    __builtin_memcpy(eth->h_dest, tmp, ETH_ALEN);
}

SEC("xdp")
int xdp_tcp_tarpit(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return XDP_PASS;

    // Solo proceso IPv4
    if (eth->h_proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = (struct iphdr *)(eth + 1);
        if ((void *)(ip + 1) > data_end) return XDP_PASS;

        // Solo proceso TCP
        if (ip->protocol == IPPROTO_TCP) {
            // Asumo IP sin opciones
            struct tcphdr *tcp = (struct tcphdr *)(ip + 1);
            if ((void *)(tcp + 1) > data_end) return XDP_PASS;

            // Leer los flags TCP (offset 12 bytes desde inicio de TCP header)
            __be16 *flags_ptr = (__be16 *)((void *)tcp + 12);
            __be16 old_flags = *flags_ptr;

            // En Network Byte Order, el flag SYN es el bit 0x0002
            // Busco paquetes que SÓLO tengan el SYN (inicio de conexión / escaneo)
            if ((old_flags & bpf_htons(0x00FF)) == bpf_htons(0x0002)) {
                
                // 1. Intercambiar MACs
                swap_mac(eth);

                // 2. Intercambiar IPs
                __be32 tmp_ip = ip->saddr;
                ip->saddr = ip->daddr;
                ip->daddr = tmp_ip;

                // 3. Intercambiar Puertos (no afecta al checksum porque la suma es igual)
                __be16 tmp_port = tcp->source;
                tcp->source = tcp->dest;
                tcp->dest = tmp_port;

                // 4. Modificar Números de Secuencia
                __be32 old_seq = tcp->seq;
                __be32 old_ack_seq = tcp->ack_seq;
                
                // El ACK seq que devuelvo debe ser el SEQ recibido + 1
                __be32 new_ack_seq = bpf_htonl(bpf_ntohl(old_seq) + 1);
                // Invento un SEQ (por ejemplo 0xDEADBEEF)
                __be32 new_seq = bpf_htonl(0xDEADBEEF);
                
                tcp->seq = new_seq;
                tcp->ack_seq = new_ack_seq;

                // 5. Cambiar Flags a SYN-ACK (0x0012) manteniendo el Data Offset (primeros 4 bits)
                // 0xF000 mantiene el Data Offset. 0x0012 añade SYN y ACK.
                __be16 new_flags = (old_flags & bpf_htons(0xF000)) | bpf_htons(0x0012);
                *flags_ptr = new_flags;

                // 6. Recalcular el Checksum de TCP
                // OJO: El checksum de la pseudo-cabecera IP no cambia al intercambiar IPs
                update_csum_32(&tcp->check, old_seq, new_seq);
                update_csum_32(&tcp->check, old_ack_seq, new_ack_seq);
                update_csum(&tcp->check, old_flags, new_flags);

                // Devuelvo el SYN-ACK al escáner.
                return XDP_TX;
            }
        }
    }

    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
