#include "shim.h"
#define _glmc_vec4_mul heldout_candidate_glmc_vec4_mul


void heldout_candidate_glmc_vec4_mul(undefined8 *param_1,undefined8 *param_2,undefined8 *param_3)

{
  undefined8 uVar1;
  undefined8 uVar2;
  
  uVar1 = *param_1;
  uVar2 = *param_2;
  param_3[1] = CONCAT44((float)((ulong)param_1[1] >> 0x20) * (float)((ulong)param_2[1] >> 0x20),
                        (float)param_1[1] * (float)param_2[1]);
  *param_3 = CONCAT44((float)((ulong)uVar1 >> 0x20) * (float)((ulong)uVar2 >> 0x20),
                      (float)uVar1 * (float)uVar2);
  return;
}

