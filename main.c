/*main.c - command-line interface for the pwcheck program*/
#include "pwcheck.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#

#ifdef _WIN32
#include <conio.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

static void usage(const char *progname)
{
    printf("pwcheck - password strength and breach checker\n");
    printf("Usage: %s [options]\n\n"
           "(no options)     read a password from a hidden prompt (recommended)\n"
           " --password PW   check PW(ends up in the shell history; for testing purposes)\n"
           " --hash      also print the SHA-1 and the 5- char k-anonymity prefix\n"
           " --range-file FILE  check against a saved Have I BEEN Pwned range response\n"
           " --wordlist FILE   common password list (default: common-passwords.txt)\n"
           " --json       machine-readable output\n"
           " -- generate LEN   print a secure random password of LEN chars (8-%d)\n"
           " --help    show this help message\n\n"
           "Exit code: 0 = Ok, 1 = Weak or Breached, 2 = Usage error\n",
           progname, PW_MAX);
}

static int read_hidden(char *buf, size_t capacity)
{
#ifdef _WIN32
    size_t i = 0;
    int c;

    fputs("Password(hidden): ", stderr);
    while ((c = _getch()) != '\r' && c != '\n' && c != EOF)
    {
        if (c == '\b')
        {
            if (i)
                i--;
        }
        else if (i + 1 < capacity)
            buf[i++] = (char)c;
    }
    buf[i] = '\0';
    fputc('\n', stderr);
    return 0;
#else
    struct termios oldt, newt;
    int tty = issatty(STDIN_FILENO);
    if (tty)
    {
        tcgetattr(STDIN_FILENO, &oldt);
        newt = oldt;
        newt.c_lflag &= ~(tcflag_t)ECHO;
        tcsetattr(STDIN_FILENO, TCSANOW, &newt);
        fputs("Password(hidden): ", stderr);
    }
    char *r = fgets(buf, (int)capacity, stdin);
    if (tty)
    {
        tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
        fputc('\n', stderr);
    }
    if (!r)
        return -1;
    buf[strcspn(buf, "\r\n")] = '\0'; // remove trailing newline
    return 0;

#endif
}

static void print_report(const pw_result *r, int breach_known, long breaches)
{
    char bar[6];
    for (int i = 0; i < 5; i++)
        bar[i] = i < r->score ? '#' : '_';
    bar[5] = '\0';
    printf("Strength: %s [%s]\n", r->rating, bar);
    printf("Length: %zu Entropy: ~%.1f bits\n", r->length, r->entropy_bits);
    printf("Cracking : ~%s (offline),fast hash\n", r->crack_time);
    if (breach_known)
    {
        if (breaches > 0)
            printf("Breaches : FOUND in %ld known breaches. Do not use it.\n", breaches);
        else
            printf("Breaches : NOT FOUND in the supplied range file.\n");
    }
    if (r->wordlist_missing)
        printf(" ? Wordlist not found; common_password check skipped.\n");
    if (r->too_short)
        printf(" ! Short (%zu chars). Aim for 12 or more.\n", r->length);
    if (r->is_common)
        printf(" ! Matches a commonly used password(even with simple substitutions). Avoid it.\n");
    if (r->has_repeated)
        printf(" ! Contains repeated characters (e.g. 'aaa')\n");
    if (r->has_sequence)
        printf(" ! Contains sequence like 'abcd' or '1234'\n");
    if (r->has_keyboard)
        printf(" ! Contains a keyboard pattern like 'qwerty' or 'asdf'\n");
    if (r->has_year)
        printf(" !Contains a year, which attackers guess easily\n");
    if (!r->has_lower || !r->has_upper)
        printf(" + Mix upper and lower case letters\n");
    if (!r->has_digit)
        printf(" + Include digits\n");
    if (!r->has_symbol)
        printf(" + Include symbols or use a passphrase\n");
}

static void print_json(const pw_result *r, int breach_known, long breaches)
{
    printf("{\n \"length\": %zu,\n \"entropy_bits\": %.1f,\n \"score\": %d,\n \"rating\": \"%s\",\n \"crack_time_estimate\": \"%s\",\n \"is_common\": %s,\n \"has_repeated\": %s,\n \"has_sequence\": %s,\n \"has_keyboard_pattern\": %s,\n \"has_year\": %s,\n \"breach_count\": %ld,\n \"breach_known\": %s\n}", r->length, r->entropy_bits, r->score, r->rating, r->crack_time, r->is_common ? "true" : "false", r->has_repeated ? "true" : "false", r->has_sequence ? "true" : "false", r->has_keyboard ? "true" : "false", r->has_year ? "true" : "false", breaches, breach_known ? "true" : "false");
}

int main(int argc, char **argv)
{
    const char *password = NULL, *range_path = NULL, *wordlist_path = "common-passwords.txt";
    int show_hash = 0, as_json = 0;
    long gen_len = 0;

    for (int i = 1; i < argc; i++)
    {
        if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h"))
        {
            usage(argv[0]);
            return 0;
        }
        else if (!strcmp(argv[i], "--password") && i + 1 < argc)
        {
            password = argv[++i];
        }
        else if (!strcmp(argv[i], "--hash"))
        {
            show_hash = 1;
        }
        else if (!strcmp(argv[i], "--range-file") && i + 1 < argc)
        {
            range_path = argv[++i];
        }
        else if (!strcmp(argv[i], "--wordlist") && i + 1 < argc)
        {
            wordlist_path = argv[++i];
        }
        else if (!strcmp(argv[i], "--hash"))
        {
            show_hash = 1;
        }
        else if (!strcmp(argv[i], "--json"))
        {
            as_json = 1;
        }
        else if (!strcmp(argv[i], "--generate") && i + 1 < argc)
        {
            gen_len = strtol(argv[++i], NULL, 10);
        }
        else
        {
            fprintf(stderr, "Unknown option: %s\n\n", argv[i]);
            usage(argv[0]);
            return 2;
        }
    }

    if (gen_len > 0)
    {
        char out[PW_MAX + 1];
        if (pw_generate(out, (size_t)gen_len) != 0)
        {
            fprintf(stderr, "Could not generate password (length must be between 8 and %d)\n", PW_MAX);
            return 2;
        }

        puts(out);
        return 0;
    }

    char buf[PW_MAX + 1];
    if (!password)
    {
        if (read_hidden(buf, sizeof(buf)) != 0)
        {
            fprintf(stderr, "Error reading password\n");
            return 2;
        }
        password = buf;
    }

    pw_result result;
    pw_analyze(password, wordlist_path, &result);

    char hex[41];
    pw_sha1_hex(password, hex);

    int breach_known = 0;
    long breaches = 0;
    if (range_path)
    {
        FILE *f = fopen(range_path, "r");
        if (!f)
        {
            fprintf(stderr, "Could not open range file: %s\n", range_path);
            return 2;
        }

        breach_known = 1;
        if (!pw_range_lookup(hex, f, &breaches))
        {
            fprintf(stderr, "Error reading range file\n");
            fclose(f);
            return 2;
        }
        fclose(f);
    }

    if (as_json)
        print_json(&result, breach_known, breaches);
    else
        print_report(&result, breach_known, breaches);

    if (show_hash)
    {
        printf("SHA-1 : %s\n", hex);
        printf("Prefix : %.5s (only this is sent to Have I Been Pwned API)\n", hex);
        printf("Lookup : curl https://api.pwnedpasswords.com/range/%.5s > range.txt\n", hex);
    }

    return (result.score < 2 || breaches > 0) ? 1 : 0;
}
