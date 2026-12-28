#include "shim.h"
#define _glmc_mat3_mulv heldout_candidate_glmc_mat3_mulv


void heldout_candidate_glmc_mat3_mulv(undefined8 *param_1,float *param_2,undefined8 *param_3)

{
  float fVar1;
  float fVar2;
  float fVar3;
  float fVar4;
  float fVar5;
  float fVar6;
  
  fVar1 = *param_2;
  fVar2 = param_2[1];
  fVar3 = param_2[2];
  fVar4 = *(float *)(param_1 + 1);
  fVar5 = *(float *)((long)param_1 + 0x14);
  fVar6 = *(float *)(param_1 + 4);
  *param_3 = CONCAT44((float)((ulong)*(undefined8 *)((long)param_1 + 0xc) >> 0x20) * fVar2 +
                      (float)((ulong)*param_1 >> 0x20) * fVar1 +
                      (float)((ulong)param_1[3] >> 0x20) * fVar3,
                      (float)*(undefined8 *)((long)param_1 + 0xc) * fVar2 + (float)*param_1 * fVar1
                      + (float)param_1[3] * fVar3);
  *(float *)(param_3 + 1) = fVar2 * fVar5 + fVar1 * fVar4 + fVar3 * fVar6;
  return;
}

