#include <stdint.h>
typedef unsigned short Code;
typedef enum Flag { BAD=-2, OK, YES=0x10, MAX_FLAG } Flag;
typedef union Payload { double number; char raw[13]; } Payload;
typedef struct Node Node;
struct Node {
    uint8_t marker;
    Code codes[2];
    Flag flag;
    const Node *next;
    Payload body;
    long counter;
};
typedef struct { char flag; Node nodes[2]; unsigned matrix[2][3]; } Envelope;

/* Check target-dependent alignment and the XML input names. */
typedef unsigned long ULong;
typedef int32_t Coordinates[3];
typedef struct Record {
    signed char a, b;
    uint64_t wide;
    char *name, **values;
    int16_t delta;
    float x;
    double y;
    ULong count;
    Coordinates point;
    uintptr_t cookie;
    _Bool active;
} Record;
