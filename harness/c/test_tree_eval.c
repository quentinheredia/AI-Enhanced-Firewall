/* cc -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined \
 *    harness/c/tree_eval.c harness/c/test_tree_eval.c -lm -o t && ./t */
#include "tree_eval.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int failures;
#define OK(c, name) do { int ok_ = (c); failures += !ok_; \
    printf("%s  %s\n", ok_ ? "ok  " : "FAIL", name); } while (0)

static uint8_t depth[262144];

static size_t size_of(uint32_t trees, uint32_t nodes) {
    return sizeof(fwt_header) + 4u * trees + 12u * nodes;
}
static fwt_header *new_model(uint16_t trees, uint32_t nodes, uint16_t d) {
    fwt_header *h = calloc(1, size_of(trees, nodes));
    *h = (fwt_header){ .magic = FWT_MAGIC, .schema = 1, .n_trees = trees, .n_nodes = nodes,
                       .max_depth = d, .lut_shift = 4, .lut_min = -2048 };
    for (int i = 0; i < FWT_LUT; i++) h->lut[i] = (uint32_t)i * 256;
    return h;
}
static uint32_t *roots_of(fwt_header *h) { return (uint32_t *)(h + 1); }
static fwt_node *nodes_of(fwt_header *h) { return (fwt_node *)(roots_of(h) + h->n_trees); }

/* One split: DST_PORT < 1024 -> margin -1024, else +1024; missing goes right. */
static fwt_header *stump(void) {
    fwt_header *h = new_model(1, 3, 1);
    fwt_node *n = nodes_of(h);
    n[0] = (fwt_node){ 1024, FW_DST_PORT, 0, 1 };
    n[1] = (fwt_node){ -1024, FWT_LEAF, 0, 0 };
    n[2] = (fwt_node){ 1024, FWT_LEAF, 0, 0 };
    return h;
}
static void blank(fw_features *x) {
    memset(x, 0, sizeof *x);
    x->schema = 1; x->count = FW_N_FEATURES;
    for (int i = 0; i < (int)FW_N_FEATURES; i++) fw_set_missing(x, (enum fw_feature)i);
}
static const char *check(fwt_header *h, fwt_model *m) {
    return fwt_validate((uint8_t *)h, size_of(h->n_trees, h->n_nodes), &FWT_LIMITS_STANDARD,
                        depth, sizeof depth, m);
}
static int rejects(void (*damage)(fwt_header *, fwt_node *), const char *why) {
    fwt_header *h = stump(); fwt_model m;
    damage(h, nodes_of(h));
    const char *e = check(h, &m);
    free(h);
    return e && !strcmp(e, why);
}
static void d_cycle(fwt_header *h, fwt_node *n)   { (void)h; n[0].left = 0; }
static void d_range(fwt_header *h, fwt_node *n)   { (void)h; n[0].left = 2; }
static void d_feature(fwt_header *h, fwt_node *n) { (void)h; n[0].feature = 32; }
static void d_schema(fwt_header *h, fwt_node *n)  { (void)n; h->schema = 2; }
static void d_lut(fwt_header *h, fwt_node *n)     { (void)n; h->lut[9] = 0; }
static void d_score(fwt_header *h, fwt_node *n)   { (void)n; h->lut[256] = 65537; }
static void d_orphan(fwt_header *h, fwt_node *n)  { (void)h; n[0].feature = FWT_LEAF; }

/* Complete trees, all of the maximum size: the worst case for the evaluator. */
static fwt_header *full(uint16_t trees, uint16_t d) {
    uint32_t per = (1u << (d + 1)) - 1;
    fwt_header *h = new_model(trees, trees * per, d);
    fwt_node *n = nodes_of(h);
    for (uint32_t t = 0; t < trees; t++) {
        roots_of(h)[t] = t * per;
        for (uint32_t i = 0; i < per; i++)
            n[t * per + i] = i < per / 2
                ? (fwt_node){ rand() % 2000, (uint16_t)(rand() % 32), (uint16_t)(rand() & 1), t * per + 2 * i + 1 }
                : (fwt_node){ rand() % 65 - 32, FWT_LEAF, 0, 0 };
    }
    return h;
}
static int cmp(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}
static uint64_t now_ns(void) {
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec;
}
static void profile(uint16_t trees, uint16_t d, const char *name) {
    enum { N = 200000 };
    static uint64_t ns[N];
    static fw_features xs[256];
    fwt_header *h = full(trees, d); fwt_model m; fw_raw_score s;
    const char *e = check(h, &m);
    OK(!e, name);
    if (e) { printf("      %s\n", e); return; }
    for (int k = 0; k < 256; k++) {
        blank(&xs[k]);
        for (int i = 0; i < 32; i++) if (rand() % 8) fw_set(&xs[k], (enum fw_feature)i, rand() % 2000);
    }
    uint32_t sink = 0;
    for (int i = 0; i < N; i++) {
        uint64_t t = now_ns();
        fwt_eval(&m, &xs[i & 255], &s);
        ns[i] = now_ns() - t; sink += s.score_q16;
    }
    qsort(ns, N, sizeof ns[0], cmp);
    printf("      %u trees x depth %u, %zu KB: p50 %.1f us, p99 %.1f us, max %.1f us (%u)\n",
           trees, d, size_of(trees, h->n_nodes) / 1024, ns[N / 2] / 1e3, ns[N * 99 / 100] / 1e3,
           ns[N - 1] / 1e3, sink & 1);
    free(h);
}

int main(void) {
    fw_features x; fw_raw_score s; fwt_model m;
    blank(&x);
    OK(x.valid == 0 && x.q[3] == FW_MISSING_I32 && isnan(x.f[3]), "missing: bitmask, sentinel and NaN agree");
    fw_set(&x, FW_BYTES_OUT, INT64_C(9000000000));
    OK(x.q[FW_BYTES_OUT] == INT32_MAX, "counters saturate");
    fw_set(&x, FW_TTL, INT64_MIN);
    OK(x.q[FW_TTL] != FW_MISSING_I32, "a real value can never equal the sentinel");

    fwt_header *h = stump();
    OK(!check(h, &m), "valid model accepted");
    fw_set(&x, FW_DST_PORT, 443); fwt_eval(&m, &x, &s);
    OK(s.score_q16 == 16384 && s.reason_code == 0, "left branch scores 0.25");
    fw_set(&x, FW_DST_PORT, 1024); fwt_eval(&m, &x, &s);
    OK(s.score_q16 == 49152 && s.reason_code == FW_DST_PORT + 1, "value equal to threshold goes right, 0.75");
    fw_set_missing(&x, FW_DST_PORT); fwt_eval(&m, &x, &s);
    OK(s.score_q16 == 49152, "missing goes right by default");
    nodes_of(h)[0].missing_left = 1; fwt_eval(&m, &x, &s);
    OK(s.score_q16 == 16384, "missing_left sends it left");
    OK(fwt_validate((uint8_t *)h, size_of(1, 3) - 1, &FWT_LIMITS_EDGE, depth, sizeof depth, &m) != NULL, "truncated file rejected");
    free(h);

    OK(rejects(d_cycle, "child out of range or not after parent"), "cycle rejected");
    OK(rejects(d_range, "child out of range or not after parent"), "child past the end rejected");
    OK(rejects(d_feature, "unknown feature index"), "unknown feature rejected");
    OK(rejects(d_schema, "unsupported feature schema"), "newer feature schema rejected");
    OK(rejects(d_lut, "LUT not monotonic"), "non-monotonic calibration rejected");
    OK(rejects(d_score, "LUT value above 1.0"), "score above 1.0 rejected");
    OK(rejects(d_orphan, "unreachable node"), "unreachable nodes rejected");
    h = full(65, 6);
    OK(fwt_validate((uint8_t *)h, size_of(65, h->n_nodes), &FWT_LIMITS_EDGE, depth, sizeof depth, &m) != NULL, "over the OpenWRT tree limit rejected");
    free(h);

    /* Random corruption must be rejected or evaluate safely (run with sanitizers). */
    srand(1);
    int accepted = 0;
    for (int r = 0; r < 20000; r++) {
        h = full(4, 4);
        size_t len = size_of(4, h->n_nodes);
        for (int k = 0; k < 3; k++) ((uint8_t *)h)[(size_t)rand() % len] ^= (uint8_t)(1 << (rand() % 8));
        if (!fwt_validate((uint8_t *)h, len, &FWT_LIMITS_STANDARD, depth, sizeof depth, &m)) {
            accepted++; fwt_eval(&m, &x, &s);
            if (s.score_q16 > FW_SCORE_ONE) failures++;
        }
        free(h);
    }
    printf("ok    20000 corrupted models: %d accepted and evaluated in range, rest rejected\n", accepted);

    fw_thresholds t = { 26214, 62259, 1 };
    OK(fw_map_score(26213, &t) == FW_ALLOW && fw_map_score(26214, &t) == FW_ESCALATE
       && fw_map_score(62259, &t) == FW_DROP, "threshold boundaries");
    t.drop_q16 = FW_SCORE_ONE + 1;
    OK(fw_thresholds_ok(&t) && fw_map_score(FW_SCORE_ONE, &t) == FW_ESCALATE, "never-drop setting");
    t.escalate_q16 = 0;
    OK(!fw_thresholds_ok(&t), "invalid thresholds refused");

    profile(64, 6, "largest OpenWRT model");
    profile(512, 8, "large standard model");
    printf(failures ? "\n%d FAILED\n" : "\nall passed\n", failures);
    return failures != 0;
}
