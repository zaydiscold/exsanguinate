#include <stdint.h>

typedef struct { char tag; double value; char end; } Plain;
typedef struct Deferred Deferred;

# pragma pack ( push , outer , 2 )
typedef struct { char tag; unsigned id; unsigned long count; char end; } Two;
struct Deferred { char tag; double value; uint16_t count; };
typedef struct { char tag; Plain row; char end; } ContainsPlain;
typedef union { double number; char bytes[9]; } OddTwo;
typedef struct { char tag; OddTwo payload; char end; } ContainsUnion;

#pragma pack(push, /* wire */ 1)
typedef struct { char tag; uint32_t id; char *name; } One;
typedef union { double number; char bytes[9]; } OddOne;

#pragma pack(push)
#pragma pack(4)
typedef struct { char tag; double value; char end; } Four;
#pragma pack()
typedef struct { char tag; double value; char end; } Reset;
#pragma pack(pop)
typedef struct { char tag; double value; char end; } BackToOne;
#pragma pack(pop)
typedef struct { char tag; double value; char end; } BackToTwo;

#pragma pack(push, inner, 1)
#pragma pack(push, 4)
#pragma pack(pop, outer) // Discard both intervening saves.
typedef struct { char tag; double value; char end; } Restored;

#pragma pack(push, 8)
typedef struct { char tag; double value; char end; } Eight;
#pragma pack(16)
typedef struct { char tag; double value; char end; } Sixteen;
#pragma pack(0)
typedef struct { char tag; One rows[2]; int value; Two item; OddTwo payload; char *next; } Combined;
#pragma pack(pop)
