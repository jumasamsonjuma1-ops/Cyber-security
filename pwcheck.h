#ifndef PWCHECK_H
#define PWCHECK_H

#include <stddef.h>
#include <stdio.h>

#define PW_MAX 256 /*longest password we analyse*/

typedef struct{
    size_t length;
    double entropy_bits;
    int score; 
    const char *rating;
    char crack_time[48];
    int wordlist_missing, too_short, is_common;
    int has_repeated, has_sequence, has_keyboard, has_year;
    int has_lower, has_upper, has_digit, has_symbol;

} pw_result;

/* Analyse a password. wordlist_path may be NULL to skip the common check. */

void pw_analyze(const char *pw, const char *wordlist_path, pw_result *out);

/* 1 if word is in the file (case_insensitive), 0 if not, -1 if file is missing*/
int pw_in_wordlist(const char *word, const char *path);

/* SHA-1 of a byte string. out is 20 raw bytes*/
void pw_sha1(const unsigned char *msg, size_t n, unsigned char out[20]);

/* Upper_case hex SHA-1 of a password (41 bytes including the NULL)*/
void pw_sha1_hex(const char *pw, char out[41]);

/* Look up a hashin a Have I Been Pwned "range" response (SUFFIX:COUNT lines). Returns 1 and sets *count if found, 0 if not found. */
int pw_range_lookup(const char *hash_hex, FILE *range, long *count);

/* Fill out with a cryptographically secure random password of len chars (8..PW_MAX) and a NULL .
Return 0 on success , -1 on failure */
int pw_generate(char *out, size_t len);

#endif
