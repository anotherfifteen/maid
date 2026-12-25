// Functions a C++ exception comes back into: the handler is not where any jump leads.
#include <cstdio>
#define NI __attribute__((noinline))
extern "C" {
NI void thrower(int x) { if (x) throw x; std::puts("no"); }
NI int answer(int x) { try { thrower(x); return 1; } catch (...) { return 2; } }
NI void swallow(int k) { try { throw k; } catch (int &) { std::puts("caught"); } }
NI int after(int x) { int r = 4; if (x) { swallow(x); r = 3; } return r; }
NI void always(int k) { std::puts("t"); throw k; }
struct held { int n; held(int k) : n(k) {} ~held() { std::printf("%d", n); } };
NI int cleans(int x) { held h(x); thrower(x); return 6; }
}
int main(int c, char **v) {
    int r = 0;
    try { r = cleans(c - 1); always(c); } catch (int k) { r += k; }
    std::printf("%d %d %d %d %d\n", answer(0), answer(1), after(0), after(1), r);
}
