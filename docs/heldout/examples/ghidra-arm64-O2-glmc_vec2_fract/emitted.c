#include "shim.h"
#define _glmc_vec2_fract heldout_candidate_glmc_vec2_fract


void heldout_candidate_glmc_vec2_fract(float *param_1,undefined4 *param_2)

{
  undefined4 uVar1;
  
  uVar1 = NEON_fminnm(*param_1 - (float)(int)*param_1,0x3f7fffff);
  *param_2 = uVar1;
  uVar1 = NEON_fminnm(param_1[1] - (float)(int)param_1[1],0x3f7fffff);
  param_2[1] = uVar1;
  return;
}

