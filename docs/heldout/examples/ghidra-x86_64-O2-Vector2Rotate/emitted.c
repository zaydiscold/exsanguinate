#include "shim.h"
#define _Vector2Rotate heldout_candidate_Vector2Rotate
#define _DAT_0000b060 (*((uint *)(image + 0xb060)))
#define _UNK_0000b064 (*((uint *)(image + 0xb064)))
#define _UNK_0000b068 (*((uint *)(image + 0xb068)))
#define _UNK_0000b06c (*((uint *)(image + 0xb06c)))

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 heldout_candidate_Vector2Rotate(undefined8 param_1)

{
  float fVar2;
  undefined8 uVar1;
  uint extraout_XMM0_Dc;
  uint extraout_XMM0_Dd;
  undefined1 auVar4 [16];
  undefined1 auVar5 [16];
  float fVar3;
  
  fVar2 = (float)((ulong)param_1 >> 0x20);
  uVar1 = ___sincosf_stret();
  fVar3 = (float)((ulong)uVar1 >> 0x20);
  heldout_write4(&(auVar4), 0, HELDOUT_BITS((_DAT_0000b060 ^ (uint)(float)uVar1)));
  heldout_write4(&(auVar4), 4, HELDOUT_BITS((_UNK_0000b064 ^ (uint)fVar3)));
  heldout_write4(&(auVar4), 8, HELDOUT_BITS((_UNK_0000b068 ^ extraout_XMM0_Dc)));
  heldout_write4(&(auVar4), 12, HELDOUT_BITS((_UNK_0000b06c ^ extraout_XMM0_Dd)));
  heldout_write4(&(auVar5), 8, HELDOUT_BITS((extraout_XMM0_Dc)));
  heldout_write8(&(auVar5), 0, HELDOUT_BITS((uVar1)));
  heldout_write4(&(auVar5), 12, HELDOUT_BITS((extraout_XMM0_Dd)));
  auVar5 = blendps(auVar4,auVar5,2);
  return CONCAT44((float)uVar1 * (float)param_1 + heldout_read4(&(auVar5), 4) * fVar2,
                  fVar3 * (float)param_1 + heldout_read4(&(auVar5), 0) * fVar2);
}

