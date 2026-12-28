#include "shim.h"
#define _crc32_z heldout_candidate_crc32_z
#define _x2n_table (*((undefined1 *)(image + 0x84c0)))

ulong heldout_candidate_crc32_z(uint param_1,byte *param_2,undefined *param_3)

{
  uint uVar1;
  uint uVar2;
  byte *pbVar3;
  uint uVar4;
  long lVar5;
  byte *pbVar6;
  ulong uVar7;
  ulong uVar8;
  ulong uVar9;
  uint uVar10;
  ulong uVar11;
  byte *pbVar12;
  ulong uVar13;
  undefined *puVar14;
  ulong uVar15;
  ulong uVar16;
  uint uVar17;
  ulong uVar18;
  uint uVar19;
  
  if (param_2 != (byte *)0x0) {
    uVar11 = (ulong)~param_1;
    pbVar12 = param_2;
    puVar14 = param_3;
    if ((param_3 != (undefined *)0x0) && (((ulong)param_2 & 7) != 0)) {
      pbVar12 = param_2 + 1;
      uVar4 = crc32b(~param_1,(uint)*param_2,0x4c11db7);
      uVar11 = (ulong)uVar4;
      puVar14 = param_3 + -1;
      if ((puVar14 != (undefined *)0x0) && (((ulong)pbVar12 & 7) != 0)) {
        pbVar12 = param_2 + 2;
        uVar4 = crc32b(uVar4,(uint)param_2[1],0x4c11db7);
        uVar11 = (ulong)uVar4;
        puVar14 = param_3 + -2;
        if ((puVar14 != (undefined *)0x0) && (((ulong)pbVar12 & 7) != 0)) {
          pbVar12 = param_2 + 3;
          uVar4 = crc32b(uVar4,(uint)param_2[2],0x4c11db7);
          uVar11 = (ulong)uVar4;
          puVar14 = param_3 + -3;
          if ((puVar14 != (undefined *)0x0) && (((ulong)pbVar12 & 7) != 0)) {
            pbVar12 = param_2 + 4;
            uVar4 = crc32b(uVar4,(uint)param_2[3],0x4c11db7);
            uVar11 = (ulong)uVar4;
            puVar14 = param_3 + -4;
            if ((puVar14 != (undefined *)0x0) && (((ulong)pbVar12 & 7) != 0)) {
              pbVar12 = param_2 + 5;
              uVar4 = crc32b(uVar4,(uint)param_2[4],0x4c11db7);
              uVar11 = (ulong)uVar4;
              puVar14 = param_3 + -5;
              if ((puVar14 != (undefined *)0x0) && (((ulong)pbVar12 & 7) != 0)) {
                pbVar12 = param_2 + 6;
                uVar4 = crc32b(uVar4,(uint)param_2[5],0x4c11db7);
                uVar11 = (ulong)uVar4;
                puVar14 = param_3 + -6;
                if ((puVar14 != (undefined *)0x0) && (((ulong)pbVar12 & 7) != 0)) {
                  pbVar12 = param_2 + 7;
                  uVar4 = crc32b(uVar4,(uint)param_2[6],0x4c11db7);
                  uVar11 = (ulong)uVar4;
                  puVar14 = param_3 + -7;
                  if ((puVar14 != (undefined *)0x0) && (((ulong)pbVar12 & 7) != 0)) {
                    uVar4 = crc32b(uVar4,(uint)param_2[7],0x4c11db7);
                    uVar11 = (ulong)uVar4;
                    pbVar12 = param_2 + 8;
                    puVar14 = param_3 + -8;
                  }
                }
              }
            }
          }
        }
      }
    }
    uVar13 = (ulong)puVar14 >> 3;
    if (&UNK_0001760f < puVar14) {
      pbVar3 = pbVar12 + 0x7cb0;
      do {
        uVar2 = 0;
        uVar4 = 0;
        lVar5 = -0x7cb0;
        pbVar6 = pbVar3;
        do {
          uVar19 = crc32x((int)uVar11,*(undefined8 *)(pbVar12 + lVar5 + 0x7cb0),0x4c11db7);
          uVar11 = (ulong)uVar19;
          uVar4 = crc32x(uVar4,*(undefined8 *)pbVar6,0x4c11db7);
          uVar2 = crc32x(uVar2,*(undefined8 *)(pbVar6 + 0x7cb0),0x4c11db7);
          pbVar6 = pbVar6 + 8;
          lVar5 = lVar5 + 8;
        } while (lVar5 != 0);
        uVar7 = 0x80000000;
        uVar19 = 0;
        while( true ) {
          if (((uVar7 & 0xa10d3d0c) != 0) &&
             (uVar19 = uVar19 ^ (uint)uVar11, ((int)uVar7 - 1U & 0xa10d3d0c) == 0)) break;
          uVar7 = uVar7 >> 1;
          uVar17 = (uint)(uVar11 >> 1);
          if ((uVar11 & 1) != 0) {
            uVar17 = uVar17 ^ 0xedb88320;
          }
          uVar11 = (ulong)uVar17;
        }
        uVar17 = 0;
        uVar11 = 0x80000000;
        uVar4 = uVar19 ^ uVar4;
        while (((uVar11 & 0xa10d3d0c) == 0 ||
               (uVar17 = uVar17 ^ uVar4, ((int)uVar11 - 1U & 0xa10d3d0c) != 0))) {
          uVar11 = uVar11 >> 1;
          uVar19 = uVar4 >> 1;
          uVar10 = uVar4 & 1;
          uVar4 = uVar19;
          if (uVar10 != 0) {
            uVar4 = uVar19 ^ 0xedb88320;
          }
        }
        pbVar12 = pbVar12 + 0x17610;
        uVar11 = (ulong)(uVar2 ^ uVar17);
        pbVar3 = pbVar3 + 0x17610;
        uVar13 = uVar13 - 0x2ec2;
      } while (0x2ec1 < uVar13);
    }
    uVar15 = (ulong)puVar14 & 7;
    uVar7 = uVar13;
    pbVar3 = pbVar12;
    if (0x95f < uVar13) {
      uVar2 = 0;
      uVar4 = 0;
      uVar16 = (ulong)(((uint)uVar13 & 0xffff) / 3);
      uVar7 = uVar16;
      if (uVar16 < 2) {
        uVar7 = 1;
      }
      do {
        uVar19 = crc32x((int)uVar11,*(undefined8 *)pbVar3,0x4c11db7);
        uVar11 = (ulong)uVar19;
        uVar4 = crc32x(uVar4,*(undefined8 *)(pbVar3 + uVar16 * 8),0x4c11db7);
        uVar2 = crc32x(uVar2,*(undefined8 *)(pbVar3 + uVar16 * 0x10),0x4c11db7);
        uVar7 = uVar7 - 1;
        pbVar3 = pbVar3 + 8;
      } while (uVar7 != 0);
      lVar5 = 6;
      uVar7 = uVar16;
      uVar9 = 0x80000000;
      do {
        uVar18 = uVar9;
        if ((uVar7 & 1) != 0) {
          uVar8 = 0x80000000;
          uVar18 = 0;
          while( true ) {
            if ((((uint)uVar8 & *(uint *)(&_x2n_table + lVar5 * 4)) != 0) &&
               (uVar18 = (ulong)((uint)uVar18 ^ (uint)uVar9),
               ((uint)uVar8 - 1 & *(uint *)(&_x2n_table + lVar5 * 4)) == 0)) break;
            uVar8 = uVar8 >> 1;
            uVar19 = (uint)(uVar9 >> 1);
            if ((uVar9 & 1) != 0) {
              uVar19 = uVar19 ^ 0xedb88320;
            }
            uVar9 = (ulong)uVar19;
          }
        }
        uVar7 = uVar7 >> 1;
        lVar5 = lVar5 + 1;
        uVar9 = uVar18;
      } while (uVar7 != 0);
      uVar19 = 0;
      uVar7 = 0x80000000;
      while( true ) {
        uVar17 = (uint)uVar18;
        if ((((uint)uVar7 & uVar17) != 0) &&
           (uVar19 = uVar19 ^ (uint)uVar11, ((uint)uVar7 - 1 & uVar17) == 0)) break;
        uVar7 = uVar7 >> 1;
        uVar17 = (uint)(uVar11 >> 1);
        if ((uVar11 & 1) != 0) {
          uVar17 = uVar17 ^ 0xedb88320;
        }
        uVar11 = (ulong)uVar17;
      }
      uVar10 = 0;
      uVar11 = 0x80000000;
      uVar4 = uVar19 ^ uVar4;
      while ((((uint)uVar11 & uVar17) == 0 ||
             (uVar10 = uVar10 ^ uVar4, ((uint)uVar11 - 1 & uVar17) != 0))) {
        uVar11 = uVar11 >> 1;
        uVar19 = uVar4 >> 1;
        uVar1 = uVar4 & 1;
        uVar4 = uVar19;
        if (uVar1 != 0) {
          uVar4 = uVar19 ^ 0xedb88320;
        }
      }
      pbVar12 = pbVar12 + uVar16 * 0x18;
      uVar13 = uVar13 + uVar16 * -3;
      uVar11 = (ulong)(uVar2 ^ uVar10);
      uVar7 = uVar13;
      pbVar3 = pbVar12;
    }
    for (; uVar13 != 0; uVar13 = uVar13 - 1) {
      uVar4 = crc32x((int)uVar11,*(undefined8 *)pbVar12,0x4c11db7);
      uVar11 = (ulong)uVar4;
      pbVar12 = pbVar12 + 8;
    }
    if (uVar15 != 0) {
      pbVar3 = pbVar3 + uVar7 * 8;
      uVar4 = crc32b((int)uVar11,(uint)*pbVar3,0x4c11db7);
      uVar11 = (ulong)uVar4;
      if (uVar15 != 1) {
        uVar4 = crc32b(uVar4,(uint)pbVar3[1],0x4c11db7);
        uVar11 = (ulong)uVar4;
        if (uVar15 != 2) {
          uVar4 = crc32b(uVar4,(uint)pbVar3[2],0x4c11db7);
          uVar11 = (ulong)uVar4;
          if (uVar15 != 3) {
            uVar4 = crc32b(uVar4,(uint)pbVar3[3],0x4c11db7);
            uVar11 = (ulong)uVar4;
            if (uVar15 != 4) {
              uVar4 = crc32b(uVar4,(uint)pbVar3[4],0x4c11db7);
              uVar11 = (ulong)uVar4;
              if (uVar15 != 5) {
                uVar4 = crc32b(uVar4,(uint)pbVar3[5],0x4c11db7);
                uVar11 = (ulong)uVar4;
                if (uVar15 != 6) {
                  uVar4 = crc32b(uVar4,(uint)pbVar3[6],0x4c11db7);
                  uVar11 = (ulong)uVar4;
                }
              }
            }
          }
        }
      }
    }
    return uVar11 ^ 0xffffffff;
  }
  return 0;
}

