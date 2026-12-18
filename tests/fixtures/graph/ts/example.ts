function leaf(): number {
    return 1;
}

export function entry(): number {
    return leaf();
}
