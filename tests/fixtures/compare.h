/* Declarations shared by the program of test_compare.py and the reconstructions of its functions. */
#include <stdint.h>
#include <stddef.h>
typedef struct node { struct node *next; int key; char *name; } node;
typedef struct { char *data; size_t len, cap; } buf;
typedef struct { int x, y; short z; unsigned char f[4]; } pt;
typedef struct { long word[18]; } status;
void *malloc(size_t); int printf(const char *, ...); int puts(const char *); size_t strlen(const char *);
int strcmp(const char *, const char *); void *memcpy(void *, const void *, size_t); void *memset(void *, int, size_t);
void exit(int) __attribute__((noreturn)); int open(const char *, int, ...); long read(int, void *, size_t);
long write(int, const void *, size_t); int close(int); char *getenv(const char *); int toupper(int); int stat(const char *, void *);
char *fgets(char *, int, void *); size_t fread(void *, size_t, size_t, void *); int getentropy(void *, size_t);
long strtol(const char *, char **, int); int *__errno_location(void);
extern int counter; extern char gbuf[64]; extern const char *names[4]; extern const int odd[3], even[3];
