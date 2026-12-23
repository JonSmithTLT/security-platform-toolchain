#include <stdint.h>
/* normal */
enum color { COLOR_RED = 0, COLOR_GREEN = 1, COLOR_BLUE = 5, COLOR_VIOLET = 737 };
/* flags, one member is an OR of others */
enum perm { PERM_READ = 1, PERM_WRITE = 2, PERM_EXEC = 4, PERM_RW = 3, PERM_ADMIN = 0x100 };
/* negative values */
enum err { ERR_OK = 0, ERR_IO = -5, ERR_AUTH = -13, ERR_BUSY = 16 };
/* two members, one value */
enum state { ST_IDLE = 0, ST_FIRST = 1, ST_ALIAS = 1, ST_LAST = 9, ST_DONE = 9 };
/* 64-bit */
enum wide { WIDE_SMALL = 1, WIDE_BIG = 0x123456789ABCLL, WIDE_TOP = 0x8000000000000001ULL };
/* one byte, signed and unsigned */
enum __attribute__((packed)) tiny_s { TS_NEG = -1, TS_POS = 7 };
enum __attribute__((packed)) tiny_u { TU_LOW = 1, TU_HIGH = 0xFF };
/* names that differ only in case */
enum Shade { SHADE_A = 10, SHADE_B = 11 };
enum SHADE { SHADE_UP_A = 20, SHADE_UP_B = 21 };
/* typedefs */
typedef enum { TD_ONE = 1, TD_TWO = 2 } td_anon_t;
typedef enum color color_alias_t;
typedef color_alias_t color_alias2_t;
typedef uint32_t port_t;
typedef int (*handler_fn)(int code, const char *text);
typedef struct { int only; } td_struct_t;
/* union in a struct */
union value { int32_t i; float f; char raw[8]; enum color c; };
typedef union value value_t;
struct msg {
    enum color color;
    enum perm perm;
    color_alias2_t alias;
    td_anon_t td;
    enum { ANON_X = 40, ANON_Y = 41 } anon;
    union value v;
    value_t v2;
    union { int left; short right; } inl;
    port_t port;
    handler_fn handler;
    enum state state;
    enum err err;
    enum wide wide;
    enum tiny_s ts;
    enum tiny_u tu;
    enum perm hist[4];
    td_struct_t tds;
};
extern struct msg g_msg;
int en_b_entry(int m);
void en_log(int code);
