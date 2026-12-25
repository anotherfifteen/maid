/* A switch through a jump table: each case is taken for its own value and writes its own number. */
int out[8];

void pick(int v) {
    switch (v) {
    case 5:
        out[0] = 50;
        break;
    case 6:
        out[1] = 61;
        break;
    case 7:
        out[2] = 72;
        break;
    case 8:
        out[3] = 83;
        break;
    case 9:
        out[4] = 94;
        break;
    case 10:
        out[5] = 105;
        break;
    case 11:
        out[6] = 116;
        break;
    default:
        out[7] = 1;
    }
}

int name(int v) {
    switch (v) {
    case 1:
        return 11;
    case 2:
        return 22;
    case 3:
        return 37;
    case 4:
        return 41;
    case 5:
        return 59;
    case 6:
        return 63;
    case 7:
        return 78;
    default:
        return 0;
    }
}
