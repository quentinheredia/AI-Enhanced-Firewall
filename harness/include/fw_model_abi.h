/* Decision-model ABI, version 1. Shared by the C and Rust data planes and by the
 * WASM and ONNX adapters. Any change to a layout or a feature's meaning needs a new
 * FW_FEATURE_SCHEMA number. */
#ifndef FW_MODEL_ABI_H
#define FW_MODEL_ABI_H

#include <stddef.h>
#include <stdint.h>

#define FW_FEATURE_SCHEMA 1u
#define FW_N_FEATURES     32u
#define FW_MISSING_I32    INT32_MIN
#define FW_SCORE_ONE      65536u /* score 1.0 in Q16 */

enum fw_feature {
    FW_PROTO = 0,          /* IP protocol number */
    FW_DST_PORT,           /* missing for ICMP */
    FW_SRC_PORT_CLASS,     /* 0 system, 1 registered, 2 ephemeral */
    FW_DIRECTION,          /* 0 outbound, 1 inbound, 2 lateral */
    FW_DST_NET_BUCKET,     /* hash of destination /24 or /48, 0..1023 */
    FW_DST_REPUTATION,     /* 0..100; missing if the prefix is not listed */
    FW_DURATION_MS,
    FW_PKTS_OUT,
    FW_PKTS_IN,
    FW_BYTES_OUT,          /* counters saturate at INT32_MAX */
    FW_BYTES_IN,
    FW_LEN_MEAN_OUT,       /* bytes */
    FW_LEN_MEAN_IN,        /* missing before the first inbound packet */
    FW_LEN_STD_OUT,        /* standard deviations need two packets */
    FW_LEN_STD_IN,
    FW_IAT_MEAN_US,        /* inter-arrival times need two packets */
    FW_IAT_STD_US,         /* needs three packets */
    FW_IAT_MIN_US,
    FW_IAT_MAX_US,
    FW_TCP_SYN,            /* this and the next four: missing unless TCP */
    FW_TCP_RST,
    FW_TCP_FIN,
    FW_TCP_INIT_WINDOW,
    FW_SYN_SYNACK_US,
    FW_TTL,                /* first outbound packet */
    FW_TLS_FLAGS,          /* bit0 TLS, bit1 QUIC, bit2 ECH extension, bit3 ALPN;
                            * 0 = known not to be TLS; missing if unknown */
    FW_JA4_BUCKET,         /* FNV-1a of the JA4 text mod 4096; missing without a ClientHello */
    FW_SNI_LEN,            /* missing if there is no SNI */
    FW_SNI_ENTROPY_Q8,     /* bits per character x 256, ignoring case */
    FW_DNS_AGE_MS,         /* since a DNS answer for this address; missing if none seen */
    FW_PAYLOAD_ENTROPY_Q8, /* bits per byte x 256; always missing for TLS and QUIC */
    FW_CHECKPOINT          /* 1, 4, 8, 16, 64, or packets so far on a timer */
};

/* 320 bytes, 64-byte aligned, no pointers.
 * `valid` is authoritative. For a missing feature i: bit i is 0, q[i] is
 * FW_MISSING_I32 and f[i] is the quiet NaN 0x7FC00000. All three always agree.
 * f[i] == (float)q[i], nothing else: scaling belongs in the model. */
typedef struct {
    uint16_t schema;       /* FW_FEATURE_SCHEMA */
    uint16_t count;        /* FW_N_FEATURES */
    uint32_t reserved0;    /* zero */
    uint64_t valid;
    uint64_t flow_hash;    /* 5-tuple hash for logging and sampling, not a feature */
    uint64_t trigger_ns;   /* kernel time of the checkpoint packet; not for models */
    int32_t  q[FW_N_FEATURES];
    float    f[FW_N_FEATURES];
    uint8_t  reserved1[32];
} __attribute__((aligned(64))) fw_features;

/* What a model produces. */
typedef struct {
    uint32_t score_q16;    /* 0..FW_SCORE_ONE, higher is more malicious */
    uint16_t reason_code;  /* 0 = none; meaning is listed in the manifest */
    uint16_t reserved;
} fw_raw_score;

/* What the harness records. latency_us is measured by the harness. A model cannot
 * report its own latency, because a faulty one could lie. */
typedef struct {
    uint32_t score_q16;
    uint16_t reason_code;
    uint16_t status;       /* enum fw_status */
    uint32_t latency_us;
    uint32_t model_gen;
} fw_decision;

enum fw_status {
    FW_OK = 0,
    FW_E_DEADLINE,         /* ONNX worker did not answer in time */
    FW_E_FUEL,             /* WASM fuel used up */
    FW_E_TRAP,             /* WASM trap or worker process died */
    FW_E_OUTPUT,           /* score out of range or NaN */
    FW_E_NO_MODEL          /* breaker open or nothing loaded */
};

/* Runtime thresholds. They come from the signed policy bundle, not from the model. */
typedef struct {
    uint32_t escalate_q16; /* score >= this: Escalate */
    uint32_t drop_q16;     /* score >= this: Drop; FW_SCORE_ONE + 1 = never drop */
    uint32_t epoch;
} fw_thresholds;

enum fw_verdict { FW_ALLOW = 0, FW_ESCALATE = 1, FW_DROP = 2 };

static inline enum fw_verdict fw_map_score(uint32_t score_q16, const fw_thresholds *t) {
    if (score_q16 >= t->drop_q16) return FW_DROP;
    if (score_q16 >= t->escalate_q16) return FW_ESCALATE;
    return FW_ALLOW;
}

static inline int fw_thresholds_ok(const fw_thresholds *t) {
    return t->escalate_q16 > 0 && t->escalate_q16 <= t->drop_q16
        && t->drop_q16 <= FW_SCORE_ONE + 1u;
}

/* Used by the feature extractor: the only two ways to write a feature. */
static inline void fw_set(fw_features *x, enum fw_feature i, int64_t v) {
    if (v > INT32_MAX) v = INT32_MAX;
    if (v < INT32_MIN + 1) v = INT32_MIN + 1; /* never collide with the sentinel */
    x->q[i] = (int32_t)v;
    x->f[i] = (float)(int32_t)v;
    x->valid |= UINT64_C(1) << i;
}
static inline void fw_set_missing(fw_features *x, enum fw_feature i) {
    union { uint32_t u; float f; } nan = { 0x7FC00000u };
    x->q[i] = FW_MISSING_I32;
    x->f[i] = nan.f;
    x->valid &= ~(UINT64_C(1) << i);
}

/* Built-in backends only. There is no dlopen: user models are data or WASM, never
 * native code. Load and unload may allocate; eval must not allocate, block or lock. */
typedef struct {
    const char *name;
    int  (*load)(const uint8_t *artifact, size_t len, void **model);
    int  (*eval)(void *model, const fw_features *x, fw_raw_score *out); /* enum fw_status */
    void (*unload)(void *model);
} fw_backend;

#define FW_ASSERT(c, m) _Static_assert(c, m)
FW_ASSERT(sizeof(fw_features) == 320, "fw_features must be 320 bytes");
FW_ASSERT(offsetof(fw_features, valid) == 8, "valid offset");
FW_ASSERT(offsetof(fw_features, q) == 32, "q offset");
FW_ASSERT(offsetof(fw_features, f) == 160, "f offset");
FW_ASSERT(FW_CHECKPOINT == FW_N_FEATURES - 1, "feature list length");
FW_ASSERT(sizeof(fw_raw_score) == 8, "fw_raw_score must be 8 bytes");
FW_ASSERT(sizeof(fw_decision) == 16, "fw_decision must be 16 bytes");

#endif
