/* MalSight static test corpus - an ordinary utility (the negative control).
 *
 * Counts lines, words and characters of the files named on the command line,
 * like `wc`. Nothing about it is suspicious; the expected verdict is benign.
 */
#include <ctype.h>
#include <stdio.h>
#include <string.h>

static void count(FILE *in, const char *name, long totals[3])
{
    long lines = 0, words = 0, chars = 0;
    int c, in_word = 0;
    while ((c = fgetc(in)) != EOF) {
        chars++;
        if (c == '\n')
            lines++;
        if (isspace(c)) {
            in_word = 0;
        } else if (!in_word) {
            in_word = 1;
            words++;
        }
    }
    printf("%8ld %8ld %8ld %s\n", lines, words, chars, name);
    totals[0] += lines;
    totals[1] += words;
    totals[2] += chars;
}

int main(int argc, char **argv)
{
    long totals[3] = { 0, 0, 0 };
    if (argc < 2 || !strcmp(argv[1], "--help")) {
        puts("usage: wordcount FILE...\nPrints line, word and character counts.");
        return argc < 2;
    }
    for (int i = 1; i < argc; i++) {
        FILE *in = fopen(argv[i], "rb");
        if (!in) {
            fprintf(stderr, "wordcount: cannot open %s\n", argv[i]);
            continue;
        }
        count(in, argv[i], totals);
        fclose(in);
    }
    if (argc > 2)
        printf("%8ld %8ld %8ld total\n", totals[0], totals[1], totals[2]);
    return 0;
}
