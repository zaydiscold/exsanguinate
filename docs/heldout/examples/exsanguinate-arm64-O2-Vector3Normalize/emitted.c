#include "shim.h"
#define Vector3Normalize heldout_candidate_Vector3Normalize

float heldout_candidate_Vector3Normalize(float d1, float d2, float d3) {
    float v6;
    float v52;
    v6 = fmaf(d3, d3, fmaf(d1, d1, d2 * d2));
    if (v6 == 0.0f) {
        v52 = d1;
    } else {
        v52 = d1 * (1.0f / sqrtf(v6));
    }
    return v52;
}
