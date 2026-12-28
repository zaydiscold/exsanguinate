#include "shim.h"
#define _glmc_mat4_inv heldout_candidate_glmc_mat4_inv


void heldout_candidate_glmc_mat4_inv(undefined1 (*param_1) [16],ulong *param_2)

{
  float fVar1;
  ulong uVar2;
  float fVar3;
  float fVar4;
  float fVar5;
  float fVar6;
  float fVar7;
  float fVar8;
  float fVar9;
  float fVar10;
  float fVar11;
  float fVar12;
  float fVar13;
  float fVar14;
  float fVar15;
  undefined1 auVar16 [16];
  undefined1 auVar18 [16];
  undefined1 auVar21 [16];
  undefined1 auVar22 [16];
  byte bVar29;
  byte bVar30;
  byte bVar31;
  byte bVar32;
  byte bVar33;
  byte bVar34;
  undefined1 auVar23 [16];
  undefined1 auVar27 [16];
  double dVar28;
  byte bVar35;
  float fVar36;
  float fVar37;
  float fVar44;
  float fVar47;
  undefined1 in_q4 [16];
  undefined1 auVar38 [16];
  undefined1 auVar42 [16];
  float fVar45;
  float fVar46;
  float fVar48;
  float fVar49;
  float fVar50;
  float fVar51;
  float fVar52;
  undefined1 auVar43 [16];
  undefined1 auVar53 [16];
  undefined1 auVar54 [16];
  undefined1 auVar55 [16];
  undefined1 auVar56 [16];
  float fVar58;
  float fVar59;
  undefined1 auVar57 [16];
  float fVar60;
  float fVar63;
  float fVar64;
  undefined1 auVar61 [16];
  undefined1 auVar62 [16];
  float fVar65;
  float fVar66;
  float fVar67;
  float fVar68;
  undefined1 auVar17 [16];
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  undefined1 auVar24 [16];
  undefined1 auVar25 [16];
  undefined1 auVar26 [16];
  undefined1 auVar39 [16];
  undefined1 auVar40 [16];
  undefined1 auVar41 [16];
  
  auVar53 = *param_1;
  auVar56 = param_1[1];
  auVar57 = param_1[2];
  fVar3 = heldout_read4(&(auVar53), 0);
  auVar38._4_12_ = in_q4._4_12_;
  heldout_write4(&(auVar38), 0, HELDOUT_BITS((fVar3)));
  fVar5 = heldout_read4(&(auVar53), 4);
  heldout_write4(&(auVar40), 12, HELDOUT_BITS((heldout_read4(&(in_q4), 12))));
  heldout_write8(&(auVar40), 0, HELDOUT_BITS((heldout_read8(&(auVar38), 0))));
  heldout_write4(&(auVar40), 8, HELDOUT_BITS((fVar5)));
  fVar10 = heldout_read4(&(auVar57), 0);
  heldout_write8(&(auVar39), 8, HELDOUT_BITS((heldout_read8(&(auVar40), 8))));
  heldout_write4(&(auVar39), 4, HELDOUT_BITS((fVar10)));
  heldout_write4(&(auVar39), 0, HELDOUT_BITS((fVar3)));
  fVar12 = heldout_read4(&(auVar57), 4);
  auVar41._0_12_ = auVar39._0_12_;
  heldout_write4(&(auVar41), 12, HELDOUT_BITS((fVar12)));
  fVar7 = heldout_read4(&(auVar53), 8);
  auVar61._4_12_ = auVar53._4_12_;
  heldout_write4(&(auVar61), 0, HELDOUT_BITS((fVar7)));
  fVar63 = heldout_read4(&(auVar53), 12);
  heldout_write8(&(auVar16), 0, HELDOUT_BITS((heldout_read8(&(auVar61), 0))));
  heldout_write4(&(auVar16), 8, HELDOUT_BITS((fVar63)));
  heldout_write4(&(auVar16), 12, HELDOUT_BITS((fVar63)));
  fVar14 = heldout_read4(&(auVar57), 8);
  heldout_write8(&(auVar55), 8, HELDOUT_BITS((heldout_read8(&(auVar16), 8))));
  heldout_write4(&(auVar55), 4, HELDOUT_BITS((fVar14)));
  heldout_write4(&(auVar55), 0, HELDOUT_BITS((fVar7)));
  fVar15 = heldout_read4(&(auVar57), 12);
  auVar17._0_12_ = auVar55._0_12_;
  heldout_write4(&(auVar17), 12, HELDOUT_BITS((fVar15)));
  fVar4 = heldout_read4(&(auVar56), 0);
  auVar23._4_12_ = auVar57._4_12_;
  heldout_write4(&(auVar23), 0, HELDOUT_BITS((fVar4)));
  fVar6 = heldout_read4(&(auVar56), 4);
  heldout_write8(&(auVar25), 0, HELDOUT_BITS((heldout_read8(&(auVar23), 0))));
  heldout_write4(&(auVar25), 8, HELDOUT_BITS((fVar6)));
  heldout_write4(&(auVar25), 12, HELDOUT_BITS((fVar15)));
  fVar11 = (float)*(unkbyte9 *)param_1[3];
  heldout_write8(&(auVar24), 8, HELDOUT_BITS((heldout_read8(&(auVar25), 8))));
  heldout_write4(&(auVar24), 4, HELDOUT_BITS((fVar11)));
  heldout_write4(&(auVar24), 0, HELDOUT_BITS((fVar4)));
  fVar13 = (float)((unkuint9)*(unkbyte9 *)param_1[3] >> 0x20);
  auVar26._0_12_ = auVar24._0_12_;
  heldout_write4(&(auVar26), 12, HELDOUT_BITS((fVar13)));
  fVar1 = (float)*(undefined8 *)(param_1[3] + 8);
  fVar8 = heldout_read4(&(auVar56), 8);
  auVar57._4_12_ = auVar56._4_12_;
  heldout_write4(&(auVar57), 0, HELDOUT_BITS((fVar8)));
  fVar9 = heldout_read4(&(auVar56), 12);
  heldout_write8(&(auVar19), 0, HELDOUT_BITS((heldout_read8(&(auVar57), 0))));
  heldout_write4(&(auVar19), 8, HELDOUT_BITS((fVar9)));
  heldout_write4(&(auVar19), 12, HELDOUT_BITS((fVar9)));
  heldout_write8(&(auVar18), 8, HELDOUT_BITS((heldout_read8(&(auVar19), 8))));
  heldout_write4(&(auVar18), 4, HELDOUT_BITS((fVar1)));
  heldout_write4(&(auVar18), 0, HELDOUT_BITS((fVar8)));
  fVar64 = (float)((ulong)*(undefined8 *)(param_1[3] + 8) >> 0x20);
  auVar20._0_12_ = auVar18._0_12_;
  heldout_write4(&(auVar20), 12, HELDOUT_BITS((fVar64)));
  auVar53 = NEON_ext(auVar41,auVar17,8,1);
  auVar56 = NEON_ext(auVar26,auVar20,8,1);
  auVar57 = NEON_ext(auVar17,auVar26,8,1);
  auVar61 = NEON_ext(auVar20,auVar41,8,1);
  heldout_write4(&(auVar62), 0, HELDOUT_BITS((heldout_read4(&(auVar61), 0) * fVar7 - heldout_read4(&(auVar57), 0) * fVar8)));
  heldout_write4(&(auVar62), 4, HELDOUT_BITS((heldout_read4(&(auVar61), 4) * fVar14 - heldout_read4(&(auVar57), 4) * fVar1)));
  heldout_write4(&(auVar62), 8, HELDOUT_BITS((heldout_read4(&(auVar61), 8) * fVar9 - heldout_read4(&(auVar57), 8) * fVar63)));
  heldout_write4(&(auVar62), 12, HELDOUT_BITS((heldout_read4(&(auVar61), 12) * fVar64 - heldout_read4(&(auVar57), 12) * fVar15)));
  fVar65 = fVar3 * fVar8 - fVar4 * fVar7;
  fVar66 = fVar10 * fVar1 - fVar11 * fVar14;
  fVar67 = fVar5 * fVar9 - fVar6 * fVar63;
  fVar68 = fVar12 * fVar64 - fVar13 * fVar15;
  heldout_write4(&(auVar42), 0, HELDOUT_BITS((fVar3 * heldout_read4(&(auVar56), 0) - fVar4 * heldout_read4(&(auVar53), 0))));
  heldout_write4(&(auVar42), 4, HELDOUT_BITS((fVar10 * heldout_read4(&(auVar56), 4) - fVar11 * heldout_read4(&(auVar53), 4))));
  heldout_write4(&(auVar42), 8, HELDOUT_BITS((fVar5 * heldout_read4(&(auVar56), 8) - fVar6 * heldout_read4(&(auVar53), 8))));
  heldout_write4(&(auVar42), 12, HELDOUT_BITS((fVar12 * heldout_read4(&(auVar56), 12) - fVar13 * heldout_read4(&(auVar53), 12))));
  auVar56 = NEON_rev64(auVar62,4);
  heldout_write4(&(auVar53), 4, HELDOUT_BITS((fVar66)));
  heldout_write4(&(auVar53), 0, HELDOUT_BITS((fVar65)));
  heldout_write4(&(auVar53), 8, HELDOUT_BITS((fVar67)));
  heldout_write4(&(auVar53), 12, HELDOUT_BITS((fVar68)));
  auVar53 = NEON_rev64(auVar53,4);
  auVar57 = NEON_rev64(auVar42,4);
  auVar61 = NEON_ext(auVar53,auVar53,8,1);
  fVar36 = heldout_read4(&(auVar42), 0) * heldout_read4(&(auVar56), 0);
  fVar44 = heldout_read4(&(auVar42), 4) * heldout_read4(&(auVar56), 4);
  fVar47 = heldout_read4(&(auVar42), 8) * heldout_read4(&(auVar56), 8);
  fVar50 = heldout_read4(&(auVar42), 12) * heldout_read4(&(auVar56), 12);
  heldout_write4(&(auVar54), 0, HELDOUT_BITS((fVar65 * heldout_read4(&(auVar61), 0))));
  heldout_write4(&(auVar54), 4, HELDOUT_BITS((fVar66 * heldout_read4(&(auVar61), 4))));
  heldout_write4(&(auVar54), 8, HELDOUT_BITS((fVar67 * heldout_read4(&(auVar61), 8))));
  heldout_write4(&(auVar54), 12, HELDOUT_BITS((fVar68 * heldout_read4(&(auVar61), 12))));
  auVar61 = NEON_rev64(auVar54,4);
  fVar65 = fVar36 + fVar44;
  fVar66 = fVar47 + fVar50;
  fVar36 = fVar36 + fVar44;
  fVar47 = fVar47 + fVar50;
  auVar55 = NEON_fmov(0x3f800000,4);
  fVar37 = heldout_read4(&(auVar55), 0) / ((fVar65 + fVar66) - (heldout_read4(&(auVar61), 0) + heldout_read4(&(auVar61), 4)));
  fVar45 = heldout_read4(&(auVar55), 4) / ((fVar36 + fVar47) - (heldout_read4(&(auVar61), 8) + heldout_read4(&(auVar61), 12)));
  fVar48 = heldout_read4(&(auVar55), 8) / ((fVar65 + fVar66) - (heldout_read4(&(auVar61), 0) + heldout_read4(&(auVar61), 4)));
  fVar51 = heldout_read4(&(auVar55), 12) / ((fVar36 + fVar47) - (heldout_read4(&(auVar61), 8) + heldout_read4(&(auVar61), 12)));
  fVar66 = fVar37 * heldout_read4(&(auVar56), 0);
  fVar65 = fVar45 * heldout_read4(&(auVar56), 4);
  fVar36 = fVar48 * heldout_read4(&(auVar56), 8);
  fVar47 = fVar51 * heldout_read4(&(auVar56), 12);
  fVar44 = heldout_read4(&(auVar53), 0) * fVar37;
  fVar50 = heldout_read4(&(auVar53), 4) * fVar45;
  fVar67 = heldout_read4(&(auVar53), 8) * fVar48;
  fVar68 = heldout_read4(&(auVar53), 12) * fVar51;
  fVar37 = heldout_read4(&(auVar57), 0) * fVar37;
  fVar45 = heldout_read4(&(auVar57), 4) * fVar45;
  fVar48 = heldout_read4(&(auVar57), 8) * fVar48;
  fVar51 = heldout_read4(&(auVar57), 12) * fVar51;
  fVar58 = (fVar5 * fVar66 - fVar67 * fVar7) + fVar48 * fVar63;
  fVar59 = (fVar13 * fVar65 - fVar68 * fVar1) + fVar51 * fVar64;
  fVar60 = (fVar12 * fVar65 - fVar68 * fVar14) + fVar51 * fVar15;
  fVar46 = (fVar3 * fVar66 - fVar36 * fVar7) + fVar44 * fVar63;
  fVar49 = (fVar11 * fVar65 - fVar47 * fVar1) + fVar50 * fVar64;
  fVar52 = (fVar10 * fVar65 - fVar47 * fVar14) + fVar50 * fVar15;
  fVar63 = (fVar3 * fVar67 - fVar36 * fVar5) + fVar37 * fVar63;
  fVar64 = (fVar11 * fVar68 - fVar47 * fVar13) + fVar45 * fVar64;
  fVar47 = (fVar10 * fVar68 - fVar47 * fVar12) + fVar45 * fVar15;
  fVar3 = (fVar3 * fVar48 - fVar44 * fVar5) + fVar37 * fVar7;
  fVar1 = (fVar11 * fVar51 - fVar50 * fVar13) + fVar45 * fVar1;
  fVar65 = (fVar10 * fVar51 - fVar50 * fVar12) + fVar45 * fVar14;
  heldout_write8(&(auVar21), 0, HELDOUT_BITS((CONCAT17((char)((uint)fVar58 >> 0x18),
                CONCAT16((char)((uint)fVar58 >> 0x10),
                         CONCAT15((char)((uint)fVar58 >> 8),
                                  CONCAT14(SUB41(fVar58,0),
                                           (fVar6 * fVar66 - fVar67 * fVar8) + fVar48 * fVar9)))) ^
       0x8000000000000000)));
  auVar21[8] = SUB41(fVar59,0);
  auVar21[9] = (char)((uint)fVar59 >> 8);
  auVar21[10] = (char)((uint)fVar59 >> 0x10);
  auVar21[0xb] = (char)((uint)fVar59 >> 0x18);
  auVar21[0xc] = SUB41(fVar60,0);
  auVar21[0xd] = (char)((uint)fVar60 >> 8);
  auVar21[0xe] = (char)((uint)fVar60 >> 0x10);
  auVar21[0xf] = (byte)((uint)fVar60 >> 0x18) ^ 0x80;
  heldout_write4(&(auVar27), 8, HELDOUT_BITS((0x80000000)));
  heldout_write8(&(auVar27), 0, HELDOUT_BITS((0x8000000080000000)));
  heldout_write4(&(auVar27), 12, HELDOUT_BITS((0x80000000)));
  dVar28 = -heldout_read8(&(auVar27), 8);
  uVar2 = CONCAT17((char)((uint)fVar46 >> 0x18),
                   CONCAT16((char)((uint)fVar46 >> 0x10),
                            CONCAT15((char)((uint)fVar46 >> 8),
                                     CONCAT14(SUB41(fVar46,0),
                                              (fVar4 * fVar66 - fVar36 * fVar8) + fVar44 * fVar9))))
          ^ 0x80000000;
  auVar43[8] = SUB41(fVar49,0) ^ SUB81(dVar28,0);
  heldout_write8(&(auVar43), 0, HELDOUT_BITS((uVar2)));
  bVar29 = (byte)((ulong)dVar28 >> 8);
  auVar43[9] = (byte)((uint)fVar49 >> 8) ^ bVar29;
  bVar30 = (byte)((ulong)dVar28 >> 0x10);
  auVar43[10] = (byte)((uint)fVar49 >> 0x10) ^ bVar30;
  bVar31 = (byte)((ulong)dVar28 >> 0x18);
  auVar43[0xb] = (byte)((uint)fVar49 >> 0x18) ^ bVar31;
  bVar32 = (byte)((ulong)dVar28 >> 0x20);
  auVar43[0xc] = SUB41(fVar52,0) ^ bVar32;
  bVar33 = (byte)((ulong)dVar28 >> 0x28);
  auVar43[0xd] = (byte)((uint)fVar52 >> 8) ^ bVar33;
  bVar34 = (byte)((ulong)dVar28 >> 0x30);
  auVar43[0xe] = (byte)((uint)fVar52 >> 0x10) ^ bVar34;
  bVar35 = (byte)((ulong)dVar28 >> 0x38);
  auVar43[0xf] = (byte)((uint)fVar52 >> 0x18) ^ bVar35;
  heldout_write8(&(auVar56), 0, HELDOUT_BITS((CONCAT17((char)((uint)fVar63 >> 0x18),
                CONCAT16((char)((uint)fVar63 >> 0x10),
                         CONCAT15((char)((uint)fVar63 >> 8),
                                  CONCAT14(SUB41(fVar63,0),
                                           (fVar4 * fVar67 - fVar36 * fVar6) + fVar37 * fVar9)))) ^
       0x8000000000000000)));
  auVar56[8] = SUB41(fVar64,0);
  auVar56[9] = (char)((uint)fVar64 >> 8);
  auVar56[10] = (char)((uint)fVar64 >> 0x10);
  auVar56[0xb] = (char)((uint)fVar64 >> 0x18);
  auVar56[0xc] = SUB41(fVar47,0);
  auVar56[0xd] = (char)((uint)fVar47 >> 8);
  auVar56[0xe] = (char)((uint)fVar47 >> 0x10);
  auVar56[0xf] = (byte)((uint)fVar47 >> 0x18) ^ 0x80;
  param_2[1] = heldout_read8(&(auVar21), 8);
  *param_2 = heldout_read8(&(auVar21), 0);
  param_2[3] = heldout_read8(&(auVar43), 8);
  param_2[2] = uVar2;
  uVar2 = CONCAT17((char)((uint)fVar3 >> 0x18),
                   CONCAT16((char)((uint)fVar3 >> 0x10),
                            CONCAT15((char)((uint)fVar3 >> 8),
                                     CONCAT14(SUB41(fVar3,0),
                                              (fVar4 * fVar48 - fVar44 * fVar6) + fVar37 * fVar8))))
          ^ 0x80000000;
  auVar22[8] = SUB41(fVar1,0) ^ SUB81(dVar28,0);
  heldout_write8(&(auVar22), 0, HELDOUT_BITS((uVar2)));
  auVar22[9] = (byte)((uint)fVar1 >> 8) ^ bVar29;
  auVar22[10] = (byte)((uint)fVar1 >> 0x10) ^ bVar30;
  auVar22[0xb] = (byte)((uint)fVar1 >> 0x18) ^ bVar31;
  auVar22[0xc] = SUB41(fVar65,0) ^ bVar32;
  auVar22[0xd] = (byte)((uint)fVar65 >> 8) ^ bVar33;
  auVar22[0xe] = (byte)((uint)fVar65 >> 0x10) ^ bVar34;
  auVar22[0xf] = (byte)((uint)fVar65 >> 0x18) ^ bVar35;
  param_2[5] = heldout_read8(&(auVar56), 8);
  param_2[4] = heldout_read8(&(auVar56), 0);
  param_2[7] = heldout_read8(&(auVar22), 8);
  param_2[6] = uVar2;
  return;
}

