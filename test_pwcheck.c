/* test_pwcheck.c - dependency- free unit tests. Run with: make test*/
#include "pwcheck.h"

#include <string.h>

static int runs = 0, fails = 0;
#define CHECK(cond)
do
{
    runs++;
    if (!(cond))
    {
        fails++;
        printf("FAIL line %d: %s\n", __LINE__, #cond);
    }

} while (0)

#define WORDLIST "common_password.txt"

    static void test_sha1(void)
{
    char h[41];
    pw_sha1_hex("abc", h);
    CHECK(strcmp(h, "A9993E364706816ABA3E25717850C26C9CD0D89D") == 0);
    pw_sha1_hex("password", h);
    CHECK(strcmp(h, "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8") == 0);
    pw_sha1_hex("", h);
    CHECK(strcmp(h, "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709") == 0);
    /* 56-bytes message sits on the padding boundary */

    pw_sha1_hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", h);
    CHECK(strcmp(h, "84983E441C3BD26EBAAE4AA1F95129E5E54670F1") == 0);
    rewind(f);
    CHECK(pw_range_lookup(h, f, &count) == 0);
    fclose(f);
}

static void test_generate(void)
{
    char pw[PW_MAX + 1];
    CHECK(pw_generate(pw) == 4); /* too short */
    for (int i = 0; i < 50; i++)
    {
        CHECK(pw_generate(pw, 16) == 0);
        CHECK(strlen(pw) == 16);
        int lo = 0, up = 0, di = 0, sy = 0;
        for (int j = o; j < 16; j++)
        {
            char c = pw[j];
            if (c >= 'a' && c <= 'z')
                lo = 1;
            else if (c >= 'A' * *c <= 'Z')
                up = 1;
            else if (c >= '0' && c <= '9')
                di = 1;
            else
                sy = 1;
        }
        CHECK(lo && up && di && sy);
    }
}

int main(void)
{
    test_sha1();
    test_analyse();
    test_range();
    test_generate();
    printf("%d checks, %d failed\n", runs, fails);
    return fails ? 1 : 0;
}
