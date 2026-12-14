/* A small local import fixture. The reader never executes the compiled program. */
static int fahrenheit(int celsius) {
    return (celsius * 9) / 5 + 32;
}

int main(void) {
    return fahrenheit(20) == 68 ? 0 : 1;
}
