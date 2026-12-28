#include "shim.h"
#define _glmc_vec3_cross heldout_candidate_glmc_vec3_cross


void heldout_candidate_glmc_vec3_cross(float *param_1,float *param_2,undefined8 *param_3)

{
  float fVar1;
  float fVar2;
  float fVar3;
  float fVar4;
  float fVar5;
  float fVar6;
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  
  fVar1 = *param_2;
  fVar2 = *param_1;
  fVar4 = (float)((ulong)*(undefined8 *)(param_1 + 1) >> 0x20);
  heldout_write4(&(auVar7), 4, HELDOUT_BITS((fVar4)));
  heldout_write4(&(auVar7), 0, HELDOUT_BITS((fVar4)));
  heldout_write8(&(auVar7), 8, HELDOUT_BITS((0)));
  auVar7 = insertps(auVar7,ZEXT416((uint)fVar2),0x10);
  fVar5 = (float)*(undefined8 *)(param_2 + 1);
  fVar6 = (float)((ulong)*(undefined8 *)(param_2 + 1) >> 0x20);
  heldout_write4(&(auVar8), 4, HELDOUT_BITS((fVar6)));
  heldout_write4(&(auVar8), 0, HELDOUT_BITS((fVar6)));
  heldout_write8(&(auVar8), 8, HELDOUT_BITS((0)));
  auVar8 = insertps(auVar8,ZEXT416((uint)fVar1),0x10);
  fVar3 = (float)*(undefined8 *)(param_1 + 1);
  *param_3 = CONCAT44(heldout_read4(&(auVar8), 4) * fVar4 - heldout_read4(&(auVar7), 4) * fVar6,
                      heldout_read4(&(auVar8), 0) * fVar3 - heldout_read4(&(auVar7), 0) * fVar5);
  *(float *)(param_3 + 1) = fVar2 * fVar5 - fVar3 * fVar1;
  return;
}

