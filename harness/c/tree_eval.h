/* Reference evaluator for the quantized-tree backend (.fwt artifact). */
#ifndef FW_TREE_EVAL_H
#define FW_TREE_EVAL_H
#include "../include/fw_model_abi.h"

#define FWT_MAGIC 0x31545746u /* "FWT1" */
#define FWT_LEAF  0xFFFFu
#define FWT_LUT   257

/* File: header, uint32 roots[n_trees], node nodes[n_nodes]. Little-endian. */
typedef struct {
    uint32_t magic;
    uint16_t schema;
    uint16_t n_trees;
    uint32_t n_nodes;
    uint16_t max_depth;
    uint16_t lut_shift;          /* log2 of the margin step between LUT entries */
    int32_t  base_margin;
    int32_t  lut_min;            /* margin of lut[0] */
    uint32_t lut[FWT_LUT];       /* calibrated margin -> Q16 score, non-decreasing */
} fwt_header;

typedef struct {
    int32_t  value;              /* split: go left if q < value; leaf: margin */
    uint16_t feature;            /* FWT_LEAF for a leaf */
    uint16_t missing_left;       /* 1: a missing feature goes left */
    uint32_t left;               /* right child is left + 1 */
} fwt_node;

FW_ASSERT(sizeof(fwt_node) == 12, "node size");

typedef struct { uint32_t max_trees, max_depth, max_nodes; } fwt_limits;
extern const fwt_limits FWT_LIMITS_EDGE;      /* OpenWRT */
extern const fwt_limits FWT_LIMITS_STANDARD;  /* Docker, Enterprise */

typedef struct {
    const fwt_header *h;
    const uint32_t *roots;
    const fwt_node *nodes;
} fwt_model;

/* Checks everything eval relies on. Returns NULL if valid, otherwise the reason.
 * `depth` is caller scratch of n_nodes bytes. The buffer must be 4-byte aligned. */
const char *fwt_validate(const uint8_t *buf, size_t len, const fwt_limits *lim,
                         uint8_t *depth, size_t depth_len, fwt_model *out);

/* No allocation, no locks, no floating point. At most n_trees * max_depth steps. */
void fwt_eval(const fwt_model *m, const fw_features *x, fw_raw_score *out);
#endif
