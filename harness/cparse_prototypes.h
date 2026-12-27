#include <stddef.h>
#include <stdint.h>
typedef unsigned short Code;
typedef struct Point { int x, y; } Point;
typedef char Label[12];

extern int sum(int left, int right);
void reset(void);
const char *lookup(Code code, const Point *at);
void *resize(void *block, size_t size);
unsigned long long count_values(const uint32_t values[8], unsigned length);
Point translate(Point value, int, int);
void set_label(Label name, char **destination);
void release_all(void **, unsigned);
double weight(float fraction, double scale);
void trace_values(const char *format, ...);
