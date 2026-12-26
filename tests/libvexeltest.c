int vexel_global = 31;
static _Thread_local int counter = 7;

int vexel_next(void) {
    return ++counter;
}

int vexel_sum(int x) {
    return vexel_global + x;
}
