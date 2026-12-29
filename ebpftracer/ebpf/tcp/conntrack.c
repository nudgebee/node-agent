#define IPPROTO_TCP 6
#define AF_INET     2
#define AF_INET6    10

struct inet_addr {
    __be32 ip[4];
};

struct nf_conntrack_man {
    struct inet_addr addr;
    __be16 port;
    __be16 l3num;           // Layer 3 protocol (e.g., AF_INET, AF_INET6)
};

struct nf_conntrack_tuple {
    struct nf_conntrack_man src;
    struct {
        struct inet_addr addr;
        __be16 port;
        __u8 protonum;         // Protocol number (TCP, UDP, ICMP, etc.)
        __u8 dir;              // Direction
    } dst;
};

struct nf_conntrack_tuple_hash {
    __u8 __pad[16];
    struct nf_conntrack_tuple tuple;
};

struct nf_conn {
    __u8 __pad[16];
    struct nf_conntrack_tuple_hash tuplehash[2];
};

struct ipPort {
    __u8 ip[16];
    __u16 port;
};

// A connection as the socket that opened it has it: its local address and the one it
// connected to, before any translation.
struct ct_connection {
    struct ipPort src;
    struct ipPort dst;
};

// The destination that conntrack translated a connection's to, such as the pod behind a
// service's address. A connection whose destination was not translated has no entry.
//
// The local address alone does not identify a connection: the kernel reuses a local port
// as soon as the destination differs, and an external connection would get the pod that an
// earlier one from the same port went to.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(key_size, sizeof(struct ct_connection));
    __uint(value_size, sizeof(struct ipPort));
    __uint(max_entries, 10240);
} actual_destinations SEC(".maps");

static __always_inline
void ct_ip_port(struct ipPort *p, struct inet_addr *addr, __be16 port, __be16 l3num) {
    if (l3num == AF_INET) {
        p->ip[10] = 0xff;
        p->ip[11] = 0xff;
        __builtin_memcpy(&p->ip[12], &addr->ip, 4);
    } else if (l3num == AF_INET6) {
        __builtin_memcpy(&p->ip, &addr->ip, 16);
    }
    p->port = bpf_ntohs(port);
}

static __always_inline
int handle_ct(struct pt_regs *ctx, struct nf_conn conn)
{
    struct nf_conntrack_tuple orig = conn.tuplehash[0].tuple;
    struct nf_conntrack_tuple repl = conn.tuplehash[1].tuple;

    if (repl.dst.protonum != IPPROTO_TCP) {
        return 0;
    }
    if (orig.dst.port == repl.src.port &&
        orig.dst.addr.ip[0] == repl.src.addr.ip[0] && orig.dst.addr.ip[1] == repl.src.addr.ip[1] &&
        orig.dst.addr.ip[2] == repl.src.addr.ip[2] && orig.dst.addr.ip[3] == repl.src.addr.ip[3]) {
        return 0;
    }
    // The source is the original one: a connection that leaves the node can have the
    // node's address as its translated source.
    struct ct_connection c = {};
    struct ipPort actualDst = {};
    ct_ip_port(&c.src, &orig.src.addr, orig.src.port, orig.src.l3num);
    ct_ip_port(&c.dst, &orig.dst.addr, orig.dst.port, orig.src.l3num);
    ct_ip_port(&actualDst, &repl.src.addr, repl.src.port, repl.src.l3num);
    bpf_map_update_elem(&actual_destinations, &c, &actualDst, BPF_ANY);
    return 0;
}

SEC("kprobe/nf_ct_deliver_cached_events")
int nf_ct_deliver_cached_events(struct pt_regs *ctx) {
    struct nf_conn conn;
    if (bpf_probe_read(&conn, sizeof(conn), (void *)PT_REGS_PARM1(ctx)) != 0) {
        return 0;
    }
    return handle_ct(ctx, conn);
}
