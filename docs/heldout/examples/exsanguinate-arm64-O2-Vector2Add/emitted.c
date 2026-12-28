#include "shim.h"
#define Vector2Add heldout_candidate_Vector2Add

float heldout_candidate_Vector2Add(float d1, double d2, float d3) {
    return d1 + d3;
}
