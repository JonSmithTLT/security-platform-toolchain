/* Three overflows, two in one file and one in a file of the same name. Run without UBSan's stacks. */
int first(int), second(int), third(int);
int main(int argc, char **argv) {
  const char which = argv[argc - 1][0];
  return (which == 'f' ? first(argc) : which == 's' ? second(argc) : third(argc)) == 0;
}
