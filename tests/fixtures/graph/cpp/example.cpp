int entry();

int leaf() {
    return entry();
}

int entry() {
    return leaf();
}
