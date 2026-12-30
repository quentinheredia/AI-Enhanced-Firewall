#include "tree_eval.h"
#include <string.h>

/* The format is little-endian. Big-endian MIPS targets convert the artifact once at
 * load time, before validation; this reference build does not include that step. */
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "convert the artifact to host byte order first"
#endif

const fwt_limits FWT_LIMITS_EDGE     = { 64, 6, 8128 };
const fwt_limits FWT_LIMITS_STANDARD = { 512, 10, 262144 };

const char *fwt_validate(const uint8_t *buf, size_t len, const fwt_limits *lim,
                         uint8_t *depth, size_t depth_len, fwt_model *out) {
    if (len < sizeof(fwt_header)) return "truncated header";
    if ((uintptr_t)buf % 4) return "misaligned buffer";
    const fwt_header *h = (const fwt_header *)(const void *)buf;
    if (h->magic != FWT_MAGIC) return "bad magic";
    if (h->schema != FW_FEATURE_SCHEMA) return "unsupported feature schema";
    if (h->n_trees == 0 || h->n_trees > lim->max_trees) return "tree count over limit";
    if (h->max_depth == 0 || h->max_depth > lim->max_depth) return "declared depth over limit";
    if (h->n_nodes == 0 || h->n_nodes > lim->max_nodes) return "node count over limit";
    if (h->lut_shift > 22) return "lut_shift out of range";
    uint64_t want = sizeof(fwt_header) + 4ull * h->n_trees + 12ull * h->n_nodes;
    if (len != want) return "size does not match header";
    if (depth_len < h->n_nodes) return "scratch too small";

    for (int i = 0; i < FWT_LUT; i++) {
        if (h->lut[i] > FW_SCORE_ONE) return "LUT value above 1.0";
        if (i && h->lut[i] < h->lut[i - 1]) return "LUT not monotonic";
    }
    const uint32_t *roots = (const uint32_t *)(const void *)(buf + sizeof(fwt_header));
    const fwt_node *nodes = (const fwt_node *)(const void *)(roots + h->n_trees);

    /* Depth 0 = not reached yet. Children always have a higher index than their parent,
     * so one forward pass finds every depth and cycles are impossible. */
    memset(depth, 0, h->n_nodes);
    for (uint32_t t = 0; t < h->n_trees; t++) {
        if (roots[t] >= h->n_nodes) return "root out of range";
        if (depth[roots[t]]) return "shared root";
        depth[roots[t]] = 1;
    }
    for (uint32_t i = 0; i < h->n_nodes; i++) {
        const fwt_node *n = &nodes[i];
        if (!depth[i]) return "unreachable node";
        if (n->feature == FWT_LEAF) continue;
        if (n->feature >= FW_N_FEATURES) return "unknown feature index";
        if (n->missing_left > 1) return "bad missing_left flag";
        if (n->value == FW_MISSING_I32) return "threshold equals missing sentinel";
        if (n->left <= i || n->left >= h->n_nodes - 1) return "child out of range or not after parent";
        if (depth[n->left] || depth[n->left + 1]) return "node has two parents";
        if (depth[i] > h->max_depth) return "tree deeper than declared";
        depth[n->left] = depth[n->left + 1] = (uint8_t)(depth[i] + 1);
    }
    out->h = h; out->roots = roots; out->nodes = nodes;
    return NULL;
}

void fwt_eval(const fwt_model *m, const fw_features *x, fw_raw_score *out) {
    int64_t margin = m->h->base_margin;
    int32_t best = 0;
    uint16_t reason = 0;

    for (uint32_t t = 0; t < m->h->n_trees; t++) {
        uint32_t i = m->roots[t];
        uint16_t last = FWT_LEAF;
        while (m->nodes[i].feature != FWT_LEAF) {
            const fwt_node *n = &m->nodes[i];
            uint32_t present = (uint32_t)(x->valid >> n->feature) & 1u;
            uint32_t left = present ? (x->q[n->feature] < n->value) : n->missing_left;
            last = n->feature;
            i = n->left + (left ^ 1u);
        }
        int32_t leaf = m->nodes[i].value;
        margin += leaf;
        /* Reason: last feature tested in the tree that pushed hardest towards malicious. */
        if (leaf > best && last != FWT_LEAF) { best = leaf; reason = (uint16_t)(last + 1); }
    }

    /* Calibrated margin -> probability, linear between LUT points. */
    int64_t off = margin - m->h->lut_min;
    int64_t max = (int64_t)(FWT_LUT - 1) << m->h->lut_shift;
    uint32_t s;
    if (off <= 0) s = m->h->lut[0];
    else if (off >= max) s = m->h->lut[FWT_LUT - 1];
    else {
        uint32_t k = (uint32_t)(off >> m->h->lut_shift);
        uint64_t frac = (uint64_t)off & ((UINT64_C(1) << m->h->lut_shift) - 1);
        uint64_t rise = m->h->lut[k + 1] - m->h->lut[k];
        s = m->h->lut[k] + (uint32_t)((rise * frac) >> m->h->lut_shift);
    }
    out->score_q16 = s;
    out->reason_code = reason;
    out->reserved = 0;
}
