/* Functions that keep two values through calls: with their return address that is three words on the stack, so a
   compiler adds a fourth to keep it aligned. gcc -Os does it with `push rdx` and ends with `pop rax`: a register
   saved that nobody reads. They take one and two arguments. */
struct in {
    int left;
    unsigned char *at;
};

int refill(struct in *f)
{
    return f->left < -3 ? 'x' : ' ';
}

int space(int c)
{
    return c == ' ' || c == '\t';
}

void skipws(struct in *f)
{
    int c;
    do
        c = --f->left >= 0 ? *f->at++ : refill(f);
    while (c <= 127 && space(c));
    f->at--;
    f->left++;
}

void fill(struct in *f, int with)
{
    while (f->left > 0) {
        f->left -= space(with) + 1;
        if (refill(f) == with)
            f->left--;
    }
}
