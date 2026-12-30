/* Layouts shared by sensor.bpf.c and crates/sensord/src/kernel.rs. Increase PIN_DIR's
 * version in the loader whenever a pinned map's layout changes. */
#ifndef SENSOR_H
#define SENSOR_H

#define MAX_RULES 1024

/* Direction indexes: 0 = from the LAN, 1 = towards the LAN. */
struct flow_key {
    __u8  lan[16];                  /* IPv4 as ::ffff:a.b.c.d */
    __u8  remote[16];
    __u16 lan_port;                 /* host byte order; 0 if the protocol has none */
    __u16 remote_port;
    __u8  proto;
    __u8  pad[3];
};

struct flow_state {
    __u64 first_ns, last_ns;
    __u64 undecided_ns;             /* since when a verdict has been pending */
    __u64 pkts[2], bytes[2];
    __u64 len_sq[2];
    __u64 iat_sum_us, iat_sq_us;
    __u64 iat_count;
    __u64 syn_ns;
    __u64 next_timer_ns;
    __u64 mirrored;
    __u32 iat_min_us, iat_max_us;
    __u32 syn, rst, fin;
    __u32 synack_us;                /* 0 = not seen */
    __u32 epoch;
    __u32 rule;                     /* index in the active bank, or NO_RULE */
    __u16 init_window;
    __u8  ttl;
    __u8  inbound;                  /* 1 = opened from outside */
    __u8  action;                   /* enum action */
    __u8  hello;                    /* enum hello */
    __u8  captures_left;            /* client packets that may still hold a ClientHello */
    __u8  pad;
    __u32 hello_seq;                /* TCP sequence number of the client's first byte */
    __u32 pad2;
};
enum hello { H_UNKNOWN = 0, H_NOT_TLS = 1, H_CAPTURED = 2 };

/* Comes before a copied payload in the `captures` ring buffer. */
struct capture {
    struct flow_key key;
    __u64 first_ns, now_ns;
    __u32 offset;                   /* TCP: distance from the client's first byte */
    __u32 len;
    __u32 kind;                     /* enum capture_kind */
    __u32 pad;
};
enum capture_kind { CAP_TCP = 1, CAP_QUIC = 2, CAP_DNS = 3 };

struct tls_info {                   /* written by sensord */
    __u64 first_ns;
    __u32 flags, ja4_bucket, sni_len, sni_entropy_q8;
};
#define NO_RULE 0xffffffffu

enum action { ACT_NONE = 0, ACT_ALLOW = 1, ACT_DENY = 2, ACT_INSPECT = 3 };

struct verdict {
    __u32 epoch;
    __u32 suspicious;               /* 0 = benign; malicious flows are in `blocked` */
};

struct block {
    __u64 expires_ns;
    __u32 source;                   /* 1 = Tier 1 model, 2 = DPI */
    __u32 pad;
};

struct rule {
    __u8  src[16], dst[16];
    __u8  src_prefix, dst_prefix;   /* 0 = any */
    __u8  proto, any_proto;
    __u8  direction;                /* 0 outbound, 1 inbound, 2 any */
    __u8  action;
    __u16 src_lo, src_hi, dst_lo, dst_hi;
    __u8  any_ports;
    __u8  pad[1];
};

struct config {                     /* one per bank */
    __u32 epoch;
    __u32 n_rules;
    __u32 fail_closed;
    __u32 mirror_ifindex;           /* 0 = no DPI mirror */
};

struct event {
    struct flow_key key;
    struct flow_state flow;
    __u64 trigger_ns;
    __u32 checkpoint;               /* packets so far */
    __u32 pad;
};

enum counter {
    C_PACKETS, C_BYTES, C_DROP_ACL, C_DROP_BLOCKED, C_DROP_CLOSED, C_DROP_MALFORMED,
    C_CHECKPOINTS, C_EVENTS_LOST, C_MIRRORED, C_MIRROR_SHED,
    C_CAPTURES, C_CAPTURES_LOST, C_MAX
};
#endif
