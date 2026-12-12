/* A hash resolver's pieces, as VX-API writes them: a djb2 over the name, a Jenkins one-at-a-time over
   the lower-cased name, and a djb2 with an unusual seed that no table knows. */
unsigned hash_djb2(const char *s) { unsigned h = 5381; int c; while ((c = *s++)) h = ((h << 5) + h) + c; return h; }
unsigned hash_jenkins_lower(const char *s) {
    unsigned h = 0; char c;
    while ((c = *s++)) { if (c >= 'A' && c <= 'Z') c += 32; h += (unsigned char)c; h += h << 10; h ^= h >> 6; }
    h += h << 3; h ^= h >> 11; h += h << 15; return h;
}
unsigned hash_odd_seed(const char *s) { unsigned h = 0x1337c0de; int c; while ((c = *s++)) h = h * 31 + c; return h; }
unsigned not_a_hash(const char *s) { (void)s; return 42; }
volatile unsigned sink;
int main(int argc, char **argv) {
    (void)argc;
    if (hash_odd_seed(argv[0]) == 0x9a1b2c3d) sink = 1;
    sink = hash_djb2(argv[0]) ^ hash_jenkins_lower(argv[0]) ^ not_a_hash(argv[0]);
    return 0;
}
