// SPDX-License-Identifier: GPL-2.0
/* In-kernel half of sensord. Attached to the LAN interface:
 *   ngfw_xdp         LAN -> outside: account, enforce
 *   ngfw_tc_ingress  LAN -> outside: mirror to DPI (XDP cannot clone)
 *   ngfw_tc_egress   outside -> LAN: account, enforce, mirror
 *
 * The two directions of a flow can run on different CPUs. Counters use atomic adds; the
 * timing fields can lose an update, which only blurs one inter-arrival sample. */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <linux/tcp.h>
#include <linux/types.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include "sensor.h"

#define MSEC 1000000ull
#define SECOND 1000000000ull
#define HEARTBEAT_MAX (1 * SECOND)
#define DECISION_MAX (2 * MSEC)
#define TIMER (10 * SECOND)
#define IDLE_TCP (3600 * SECOND)
#define FRAGMENT_MAX (30 * SECOND)
#define IDLE_OTHER (120 * SECOND)
#define MIRROR_WINDOW (10 * MSEC)
#define MIRROR_BUDGET 375000        /* bytes per window: 300 Mbit/s */
#define MIRROR_UNDECIDED 250000     /* the last 100 Mbit/s are for suspicious flows */
#define MIRROR_FLOW_CAP 262144

#define HELLO_MAX 8192              /* as in reassembly.rs */
#define CAPTURE_MAX 4095
#define CAPTURES_TCP 8
#define CAPTURES_QUIC 6

#define PINNED __uint(pinning, LIBBPF_PIN_BY_NAME)

struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 65536);
         __type(key, struct flow_key); __type(value, struct flow_state); PINNED; } flows SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 65536);
         __type(key, struct flow_key); __type(value, struct verdict); PINNED; } verdicts SEC(".maps");
/* Not an LRU: flooding the flow table must not be able to remove a block. */
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 65536);
         __type(key, struct flow_key); __type(value, struct block); PINNED; } blocked SEC(".maps");
/* Policy is double-buffered. `active` selects the bank with a single 32-bit write. */
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1);
         __type(key, __u32); __type(value, __u32); PINNED; } active SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 2);
         __type(key, __u32); __type(value, struct config); PINNED; } configs SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 2 * MAX_RULES);
         __type(key, __u32); __type(value, struct rule); PINNED; } rules SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, 2 * MAX_RULES);
         __type(key, __u32); __type(value, __u64); PINNED; } rule_hits SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1);
         __type(key, __u32); __type(value, __u64); PINNED; } heartbeat SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, C_MAX);
         __type(key, __u32); __type(value, __u64); PINNED; } counters SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 8 << 20); PINNED; } events SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, 1);
         __type(key, __u32); __type(value, struct flow_state); } scratch SEC(".maps");
/* First fragments that passed, so later ones, which have no ports, can join their flow. */
struct frag_key { __u8 src[16], dst[16]; __u32 id; __u8 proto, to_lan, pad[2]; };
struct frag { struct flow_key flow; __u64 seen_ns; };
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 4096);
         __type(key, struct frag_key); __type(value, struct frag); } fragments SEC(".maps");
/* Payloads travel separately, so a flood of them cannot displace checkpoint events. */
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 4 << 20); PINNED; } captures SEC(".maps");
struct capture_buffer { struct capture head; __u8 data[CAPTURE_MAX + 1]; };
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, 1);
         __type(key, __u32); __type(value, struct capture_buffer); } capture_scratch SEC(".maps");
/* Written and read by sensord only. They live here to outlast it. */
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 65536);
         __type(key, struct flow_key); __type(value, struct tls_info); PINNED; } tls SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 32768);
         __type(key, __u8[16]); __type(value, __u64); PINNED; } dns_seen SEC(".maps");
struct mirror_window { __u64 id, bytes; };
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1);
         __type(key, __u32); __type(value, struct mirror_window); } mirror_rate SEC(".maps");

static __always_inline void count(__u32 which, __u64 n) {
    __u64 *c = bpf_map_lookup_elem(&counters, &which);
    if (c) *c += n;
}

/* ---------------------------------------------------------------- parsing */
struct packet {
    struct flow_key key;
    __u32 len, segs;
    __u8 to_lan;
    __u8 ttl;
    __u8 has_tcp, tcp_flags;
    __u16 window;
    __u32 seq;                      /* of the first payload byte */
    __u32 have;                     /* bytes in this buffer */
    __u32 payload, payload_len;     /* offset in the frame; length 0 = none */
    __u8 first_fragment;            /* of several */
    __u8 is_error;                  /* ICMP error; `about` is the flow it reports on */
    __u32 frag_id;
    struct flow_key about;
};
enum parsed { P_OK, P_IGNORE, P_MALFORMED, P_LATER_FRAGMENT };
#define F_FIN 1
#define F_SYN 2
#define F_RST 4
#define F_ACK 16

static __always_inline void put4(__u8 *to, const void *from) {
    __builtin_memset(to, 0, 10);
    to[10] = to[11] = 0xff;
    __builtin_memcpy(to + 12, from, 4);
}

/* An ICMP error quotes the packet that caused it, which travelled the other way. */
static __always_inline void parse_error(void *at, void *end, struct packet *p, int v6) {
    __u8 *src = p->to_lan ? p->about.lan : p->about.remote;
    __u8 *dst = p->to_lan ? p->about.remote : p->about.lan;
    if (v6) {
        struct ipv6hdr *ip = at;
        if ((void *)(ip + 1) > end) return;
        __builtin_memcpy(src, &ip->saddr, 16);
        __builtin_memcpy(dst, &ip->daddr, 16);
        p->about.proto = ip->nexthdr;
        at = ip + 1;
    } else {
        struct iphdr *ip = at;
        if ((void *)(ip + 1) > end || ip->ihl < 5 || (ip->frag_off & bpf_htons(0x1fff))) return;
        put4(src, &ip->saddr);
        put4(dst, &ip->daddr);
        p->about.proto = ip->protocol;
        at += ip->ihl * 4;
    }
    if (p->about.proto == 6 || p->about.proto == 17 || p->about.proto == 132) {
        __be16 *port = at;
        if ((void *)(port + 2) > end) return;
        __u16 s = bpf_ntohs(port[0]), d = bpf_ntohs(port[1]);
        p->about.lan_port = p->to_lan ? s : d;
        p->about.remote_port = p->to_lan ? d : s;
    }
    p->is_error = 1;
}

static __always_inline int parse(void *data, void *end, struct packet *p) {
    struct ethhdr *eth = data;
    void *at = eth + 1;
    if (at > end) return P_IGNORE;
    __u16 type = eth->h_proto;
    #pragma unroll
    for (int i = 0; i < 2; i++) {
        if (type != bpf_htons(ETH_P_8021Q) && type != bpf_htons(ETH_P_8021AD)) break;
        __be16 *tag = at;
        if ((void *)(tag + 2) > end) return P_MALFORMED;
        type = tag[1];
        at = tag + 2;
    }

    __u8 *src = p->to_lan ? p->key.remote : p->key.lan;
    __u8 *dst = p->to_lan ? p->key.lan : p->key.remote;
    __u8 proto;
    int later_fragment = 0;
    __u32 ip_end;                   /* the frame may be padded after this */

    if (type == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = at;
        if ((void *)(ip + 1) > end || ip->ihl < 5) return P_MALFORMED;
        put4(src, &ip->saddr);
        put4(dst, &ip->daddr);
        proto = ip->protocol;
        p->ttl = ip->ttl;
        later_fragment = (ip->frag_off & bpf_htons(0x1fff)) != 0;
        p->first_fragment = !later_fragment && (ip->frag_off & bpf_htons(0x2000));
        p->frag_id = ip->id;
        ip_end = (__u32)(at - data) + bpf_ntohs(ip->tot_len);
        at += ip->ihl * 4;
    } else if (type == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip = at;
        if ((void *)(ip + 1) > end) return P_MALFORMED;
        __builtin_memcpy(src, &ip->saddr, 16);
        __builtin_memcpy(dst, &ip->daddr, 16);
        proto = ip->nexthdr;
        p->ttl = ip->hop_limit;
        at = ip + 1;
        ip_end = (__u32)(at - data) + bpf_ntohs(ip->payload_len);
        #pragma unroll
        for (int i = 0; i < 6; i++) {
            __u8 *h = at;
            if (proto != 0 && proto != 43 && proto != 60 && proto != 44) break;
            if (i == 5 || (void *)(h + 8) > end) return P_MALFORMED;
            if (proto == 44) {
                __u16 offset = bpf_ntohs(*(__be16 *)(h + 2));
                later_fragment = (offset & 0xfff8) != 0;
                p->first_fragment = !later_fragment && (offset & 1);
                __builtin_memcpy(&p->frag_id, h + 4, 4);
                at += 8;
            } else {
                at += (h[1] + 1) * 8;
            }
            proto = h[0];
            if (later_fragment) break;
        }
    } else {
        return P_IGNORE; /* ARP and other non-IP traffic */
    }

    p->key.proto = proto;
    if (later_fragment) return P_LATER_FRAGMENT;

    if (proto == 6) {
        struct tcphdr *t = at;
        if ((void *)(t + 1) > end) return P_MALFORMED;
        p->has_tcp = 1;
        p->tcp_flags = ((__u8 *)t)[13];
        p->window = bpf_ntohs(t->window);
        p->seq = bpf_ntohl(t->seq) + ((p->tcp_flags & F_SYN) ? 1 : 0);
        __u32 header = (((__u8 *)t)[12] >> 4) * 4;
        if (header < sizeof(*t)) return P_MALFORMED;
        p->payload = (__u32)(at - data) + header;
    } else if (proto == 17) {
        p->payload = (__u32)(at - data) + 8;
    }
    if (ip_end > p->have) ip_end = p->have;
    if (p->payload && p->payload < ip_end) p->payload_len = ip_end - p->payload;
    if (proto == 6 || proto == 17 || proto == 132) {
        __be16 *port = at;
        if ((void *)(port + 2) > end) return P_MALFORMED;
        __u16 s = bpf_ntohs(port[0]), d = bpf_ntohs(port[1]);
        p->key.lan_port = p->to_lan ? d : s;
        p->key.remote_port = p->to_lan ? s : d;
    } else if (proto == 1 || proto == 58) {
        __u8 *icmp = at;
        if ((void *)(icmp + 8) > end) return P_MALFORMED;
        __u8 t = *icmp;
        if (proto == 58 && t >= 133 && t <= 137) return P_IGNORE; /* neighbour discovery */
        if (proto == 1 ? (t == 3 || t == 11 || t == 12) : (t >= 1 && t <= 4))
            parse_error(icmp + 8, end, p, proto == 58);
    }
    return P_OK;
}

static __always_inline void frag_key(const struct packet *p, struct frag_key *k) {
    __builtin_memset(k, 0, sizeof(*k));
    __builtin_memcpy(k->src, p->to_lan ? p->key.remote : p->key.lan, 16);
    __builtin_memcpy(k->dst, p->to_lan ? p->key.lan : p->key.remote, 16);
    k->id = p->frag_id;
    k->proto = p->key.proto;
    k->to_lan = p->to_lan;
}

/* Gives a later fragment the ports of its first one. Without a first fragment that passed
 * it is dropped: a pair of hosts could otherwise tunnel past every port rule. */
static __always_inline int resolve_fragment(struct packet *p) {
    struct frag_key k;
    frag_key(p, &k);
    struct frag *f = bpf_map_lookup_elem(&fragments, &k);
    if (!f || bpf_ktime_get_ns() - f->seen_ns > FRAGMENT_MAX) return P_MALFORMED;
    p->key = f->flow;
    return P_OK;
}

static __always_inline void remember_fragment(const struct packet *p) {
    struct frag_key k;
    struct frag f = { .flow = p->key, .seen_ns = bpf_ktime_get_ns() };
    frag_key(p, &k);
    bpf_map_update_elem(&fragments, &k, &f, BPF_ANY);
}

/* ------------------------------------------------------------------- ACLs */
struct acl_ctx {
    const struct flow_key *key;
    __u32 base, rule;
    __u8 inbound, action;
};

static __always_inline int in_net(const __u8 *ip, const __u8 *net, __u32 prefix) {
    for (int i = 0; i < 4; i++) {
        if (prefix == 0) return 1;
        __u32 a, n, bits = prefix > 32 ? 32 : prefix;
        __builtin_memcpy(&a, ip + 4 * i, 4);
        __builtin_memcpy(&n, net + 4 * i, 4);
        __u32 mask = bpf_htonl(0xffffffffu << ((32 - bits) & 31));
        if ((a ^ n) & mask) return 0;
        prefix -= bits;
    }
    return 1;
}

static long acl_step(__u32 i, void *arg) {
    struct acl_ctx *c = arg;
    __u32 index = c->base + i;
    const struct rule *r = bpf_map_lookup_elem(&rules, &index);
    if (!r) return 1;
    const struct flow_key *k = c->key;
    if (r->direction != 2 && r->direction != c->inbound) return 0;
    if (!r->any_proto && r->proto != k->proto) return 0;
    /* A rule's source is the side that opened the connection. */
    __u16 sport = c->inbound ? k->remote_port : k->lan_port;
    __u16 dport = c->inbound ? k->lan_port : k->remote_port;
    if (!r->any_ports && (sport < r->src_lo || sport > r->src_hi ||
                          dport < r->dst_lo || dport > r->dst_hi)) return 0;
    if (!in_net(c->inbound ? k->remote : k->lan, r->src, r->src_prefix)) return 0;
    if (!in_net(c->inbound ? k->lan : k->remote, r->dst, r->dst_prefix)) return 0;
    c->action = r->action;
    c->rule = index;
    return 1;
}

static __always_inline void match_acl(struct acl_ctx *c, const struct flow_key *k, __u8 inbound,
                                      __u32 bank, const struct config *cfg) {
    c->key = k;
    c->base = bank * MAX_RULES;
    c->inbound = inbound;
    c->action = ACT_NONE;
    c->rule = NO_RULE;
    bpf_loop(cfg->n_rules > MAX_RULES ? MAX_RULES : cfg->n_rules, acl_step, c, 0);
}

/* ------------------------------------------------------------------- flow */
static __always_inline int crossed(__u64 before, __u64 after) {
    return (before < 1 && after >= 1) || (before < 4 && after >= 4) || (before < 8 && after >= 8)
        || (before < 16 && after >= 16) || (before < 64 && after >= 64);
}

static __always_inline __u8 opened_from_outside(const struct packet *p) {
    if (p->has_tcp && (p->tcp_flags & F_SYN))
        return (p->tcp_flags & F_ACK) ? !p->to_lan : p->to_lan;
    /* TCP that was already running when we started: the server has the lower port. */
    if (p->has_tcp && p->key.lan_port != p->key.remote_port)
        return p->key.lan_port < p->key.remote_port;
    return p->to_lan;
}

static __always_inline void emit(const struct packet *p, const struct flow_state *f,
                                 __u64 now, __u64 total) {
    count(C_CHECKPOINTS, 1);
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) { count(C_EVENTS_LOST, 1); return; }
    e->key = p->key;
    __builtin_memcpy(&e->flow, f, sizeof(e->flow));
    e->trigger_ns = now;
    e->checkpoint = total;
    e->pad = 0;
    bpf_ringbuf_submit(e, 0);
}

/* --------------------------------------------- handshakes and DNS answers */
static __always_inline long load(void *ctx, int xdp, __u32 from, void *to, __u32 len) {
    return xdp ? bpf_xdp_load_bytes(ctx, from, to, len) : bpf_skb_load_bytes(ctx, from, to, len);
}

static __always_inline void capture(void *ctx, int xdp, const struct packet *p,
                                    const struct flow_state *f, __u64 now, __u32 kind, __u32 offset) {
    __u32 zero = 0;
    struct capture_buffer *c = bpf_map_lookup_elem(&capture_scratch, &zero);
    if (!c) return;
    __u32 len = p->payload_len > CAPTURE_MAX ? CAPTURE_MAX : p->payload_len;
    asm volatile("" : "+r"(len));   /* keep the checks below for the verifier */
    if (len == 0 || len > CAPTURE_MAX) return;
    if (load(ctx, xdp, p->payload, c->data, len)) return;
    c->head.key = p->key;
    c->head.first_ns = f->first_ns;
    c->head.now_ns = now;
    c->head.offset = offset;
    c->head.len = len;
    c->head.kind = kind;
    c->head.pad = 0;
    count(C_CAPTURES, 1);
    if (bpf_ringbuf_output(&captures, c, sizeof(c->head) + len, 0)) count(C_CAPTURES_LOST, 1);
}

/* Copies the client's first packets while they can still be part of a ClientHello. */
static __always_inline void capture_hello(void *ctx, int xdp, const struct packet *p,
                                          struct flow_state *f, __u64 now) {
    if (!p->payload_len || !f->captures_left) return;
    if (p->to_lan != f->inbound) {
        /* A TCP server that talks has the whole hello, or never needed one. */
        if (p->has_tcp) {
            f->captures_left = 0;
            if (f->hello == H_UNKNOWN) f->hello = H_NOT_TLS;
        }
        return;
    }
    __u8 head[5] = {};
    __u32 offset = 0;
    if (p->has_tcp) {
        offset = p->seq - f->hello_seq;
        if (offset >= HELLO_MAX) return;
        if (offset == 0) {
            if (load(ctx, xdp, p->payload, head, 1)) return;
            if (head[0] != 0x16) goto not_tls;
            f->hello = H_CAPTURED;
        }
    } else {
        if (p->payload_len < 5) goto not_tls;
        if (load(ctx, xdp, p->payload, head, 5)) return;
        if ((head[0] & 0xc0) != 0xc0) goto not_tls;
        __u32 version = (__u32)head[1] << 24 | head[2] << 16 | head[3] << 8 | head[4];
        if (version != 1 && version != 0x6b3343cf) { f->captures_left = 0; return; }
        f->hello = H_CAPTURED;
    }
    f->captures_left--;
    capture(ctx, xdp, p, f, now, p->has_tcp ? CAP_TCP : CAP_QUIC, offset);
    return;
not_tls:
    f->captures_left = 0;
    if (f->hello == H_UNKNOWN) f->hello = H_NOT_TLS;
}

enum outcome { PASS, DROP, PASS_MIRROR };

static __always_inline int drop(__u32 why) { count(why, 1); return DROP; }

static __always_inline int process(void *ctx, int xdp, struct packet *p) {
    __u64 now = bpf_ktime_get_ns();
    __u32 zero = 0;
    count(C_PACKETS, p->segs);
    count(C_BYTES, p->len);

    struct block *b = bpf_map_lookup_elem(&blocked, &p->key);
    if (b && b->expires_ns > now) return drop(C_DROP_BLOCKED);

    __u32 *bankp = bpf_map_lookup_elem(&active, &zero);
    if (!bankp) return PASS;
    __u32 bank = *bankp & 1;
    struct config *cfg = bpf_map_lookup_elem(&configs, &bank);
    if (!cfg) return PASS;

    /* "Port unreachable", "packet too big" and the like belong to the flow they report on. */
    if (p->is_error) {
        struct flow_state *about = bpf_map_lookup_elem(&flows, &p->about);
        if (about && about->action != ACT_DENY && now - about->last_ns < IDLE_OTHER) return PASS;
    }

    struct flow_state *f = bpf_map_lookup_elem(&flows, &p->key);
    if (f) {
        int reopened = p->has_tcp && (p->tcp_flags & (F_SYN | F_ACK)) == F_SYN && (f->fin || f->rst);
        if (reopened || now - f->last_ns > (p->has_tcp ? IDLE_TCP : IDLE_OTHER)) {
            bpf_map_delete_elem(&flows, &p->key);
            bpf_map_delete_elem(&verdicts, &p->key);
            f = NULL;
        }
    }

    struct acl_ctx acl;
    int force = 0;
    if (!f) {
        match_acl(&acl, &p->key, opened_from_outside(p), bank, cfg);
        if (acl.rule != NO_RULE) {
            __u64 *hits = bpf_map_lookup_elem(&rule_hits, &acl.rule);
            if (hits && acl.action == ACT_DENY) *hits += p->segs;
        }
        /* Refused flows get no state, so a flood of them cannot fill the table. */
        if (acl.action == ACT_DENY) return drop(C_DROP_ACL);
        struct flow_state *n = bpf_map_lookup_elem(&scratch, &zero);
        if (!n) return PASS;
        __builtin_memset(n, 0, sizeof(*n));
        n->first_ns = n->last_ns = n->undecided_ns = now;
        n->next_timer_ns = now + TIMER;
        n->iat_min_us = 0xffffffff;
        n->epoch = cfg->epoch;
        n->inbound = acl.inbound;
        n->action = acl.action;
        n->rule = acl.rule;
        if (p->key.proto == 17) n->captures_left = CAPTURES_QUIC;
        bpf_map_update_elem(&flows, &p->key, n, BPF_NOEXIST);
        f = bpf_map_lookup_elem(&flows, &p->key);
        if (!f) return cfg->fail_closed && acl.action != ACT_ALLOW ? drop(C_DROP_CLOSED) : PASS;
    } else if (f->epoch != cfg->epoch) {
        /* Policy or model changed: judge the existing flow again, now. */
        match_acl(&acl, &p->key, f->inbound, bank, cfg);
        f->action = acl.action;
        f->rule = acl.rule;
        f->undecided_ns = now;
        f->epoch = cfg->epoch;
        force = 1;
    }

    __u32 rule = f->rule;
    if (rule != NO_RULE) {
        __u64 *hits = bpf_map_lookup_elem(&rule_hits, &rule);
        if (hits) *hits += p->segs;
    }
    if (f->action == ACT_DENY) return drop(C_DROP_ACL);

    /* Accounting */
    __u32 d = p->to_lan & 1;
    __u64 before = f->pkts[0] + f->pkts[1];
    __u64 total = before + p->segs;
    __u32 each = p->len / (p->segs ? p->segs : 1);
    __sync_fetch_and_add(&f->pkts[d], p->segs);
    __sync_fetch_and_add(&f->bytes[d], p->len);
    __sync_fetch_and_add(&f->len_sq[d], (__u64)each * each * p->segs);
    if (before) {
        __u64 us = (now - f->last_ns) / 1000;
        if (us > 0xfffffffe) us = 0xfffffffe;
        f->iat_sum_us += us;
        f->iat_sq_us += us * us;
        f->iat_count += 1;
        if (us < f->iat_min_us) f->iat_min_us = us;
        if (us > f->iat_max_us) f->iat_max_us = us;
    }
    f->last_ns = now;
    if (!p->to_lan && !f->ttl) f->ttl = p->ttl;
    if (p->has_tcp) {
        if (p->tcp_flags & F_SYN) {
            f->syn++;
            if (!(p->tcp_flags & F_ACK)) {
                if (!f->syn_ns) {
                    f->syn_ns = now;
                    f->hello_seq = p->seq;
                    f->captures_left = CAPTURES_TCP;
                }
                f->init_window = p->window;
            } else if (f->syn_ns && !f->synack_us) {
                __u64 us = (now - f->syn_ns) / 1000;
                f->synack_us = us ? (us > 0xffffffff ? 0xffffffff : us) : 1;
            }
        }
        if (p->tcp_flags & F_RST) f->rst++;
        if (p->tcp_flags & F_FIN) f->fin++;
    }

    /* Also for flows an ACL allows: the address in the answer matters to later flows. Only
     * answers to something the LAN asked. */
    if (p->key.proto == 17 && p->key.remote_port == 53 && p->to_lan && !f->inbound)
        capture(ctx, xdp, p, f, now, CAP_DNS, 0);

    if (f->action == ACT_ALLOW) return PASS;

    capture_hello(ctx, xdp, p, f, now);   /* before the event that will use it */

    int timer = now > f->next_timer_ns;
    if (timer) f->next_timer_ns = now + TIMER;
    if (force || timer || crossed(before, total)) emit(p, f, now, total);

    if (f->action == ACT_INSPECT) return PASS_MIRROR;
    struct verdict *v = bpf_map_lookup_elem(&verdicts, &p->key);
    if (v && v->epoch == cfg->epoch) return v->suspicious ? PASS_MIRROR : PASS;

    if (cfg->fail_closed) {
        __u64 *beat = bpf_map_lookup_elem(&heartbeat, &zero);
        if (!beat || now > *beat + HEARTBEAT_MAX || now > f->undecided_ns + DECISION_MAX)
            return drop(C_DROP_CLOSED);
    }
    return PASS_MIRROR; /* undecided: DPI needs to see how the flow starts */
}

/* ----------------------------------------------------------------- mirror */
static __always_inline void mirror(struct __sk_buff *skb, const struct flow_key *key) {
    __u32 zero = 0;
    __u32 *bank = bpf_map_lookup_elem(&active, &zero);
    if (!bank) return;
    __u32 index = *bank & 1;
    struct config *cfg = bpf_map_lookup_elem(&configs, &index);
    struct flow_state *f = bpf_map_lookup_elem(&flows, key);
    struct mirror_window *w = bpf_map_lookup_elem(&mirror_rate, &zero);
    if (!cfg || !cfg->mirror_ifindex || !f || !w || f->action == ACT_ALLOW) return;

    struct verdict *v = bpf_map_lookup_elem(&verdicts, key);
    int decided = v && v->epoch == cfg->epoch;
    int suspicious = f->action == ACT_INSPECT || (decided && v->suspicious);
    if (!suspicious && (decided || f->pkts[0] + f->pkts[1] > 16)) return;

    /* Per flow: the first 256 KB, then one packet in 16. */
    if (f->mirrored > MIRROR_FLOW_CAP && (bpf_get_prandom_u32() & 15)) return;

    __u64 id = bpf_ktime_get_ns() / MIRROR_WINDOW;
    if (w->id != id) { w->id = id; w->bytes = 0; }
    if (w->bytes + skb->len > (suspicious ? MIRROR_BUDGET : MIRROR_UNDECIDED)) {
        count(C_MIRROR_SHED, 1);
        return;
    }
    __sync_fetch_and_add(&w->bytes, skb->len);
    __sync_fetch_and_add(&f->mirrored, skb->len);
    if (bpf_clone_redirect(skb, cfg->mirror_ifindex, 0) == 0) count(C_MIRRORED, 1);
    else count(C_MIRROR_SHED, 1);
}

/* --------------------------------------------------------------- programs */
SEC("xdp")
int ngfw_xdp(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end;
    struct packet p = { .segs = 1, .len = end - data, .have = end - data };
    switch (parse(data, end, &p)) {
    case P_IGNORE: return XDP_PASS;
    case P_LATER_FRAGMENT: if (resolve_fragment(&p) == P_OK) break; /* fall through */
    case P_MALFORMED: count(C_DROP_MALFORMED, 1); return XDP_DROP;
    }
    if (process(ctx, 1, &p) == DROP) return XDP_DROP;
    if (p.first_fragment) remember_fragment(&p);
    return XDP_PASS;
}

static __always_inline int parse_skb(struct __sk_buff *skb, struct packet *p) {
    __u32 want = skb->len < 256 ? skb->len : 256;
    if (bpf_skb_pull_data(skb, want)) return P_MALFORMED;
    p->len = skb->wire_len > skb->len ? skb->wire_len : skb->len;
    p->have = skb->len;
    p->segs = skb->gso_segs ? skb->gso_segs : 1;
    return parse((void *)(long)skb->data, (void *)(long)skb->data_end, p);
}

SEC("classifier")
int ngfw_tc_ingress(struct __sk_buff *skb) {
    struct packet p = {};
    int parsed = parse_skb(skb, &p);
    if (parsed == P_LATER_FRAGMENT) parsed = resolve_fragment(&p);
    if (parsed == P_OK) mirror(skb, &p.key);
    return TC_ACT_UNSPEC;
}

SEC("classifier")
int ngfw_tc_egress(struct __sk_buff *skb) {
    struct packet p = { .to_lan = 1 };
    switch (parse_skb(skb, &p)) {
    case P_IGNORE: return TC_ACT_UNSPEC;
    case P_LATER_FRAGMENT: if (resolve_fragment(&p) == P_OK) break; /* fall through */
    case P_MALFORMED: count(C_DROP_MALFORMED, 1); return TC_ACT_SHOT;
    }
    int r = process(skb, 0, &p);
    if (r == DROP) return TC_ACT_SHOT;
    if (p.first_fragment) remember_fragment(&p);
    if (r == PASS_MIRROR) mirror(skb, &p.key);
    return TC_ACT_UNSPEC;
}

char LICENSE[] SEC("license") = "GPL";
