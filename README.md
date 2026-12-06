Markdown


# pwcheck: Password Strength and Breach Checker

A common-line tool written in C that rates password strength, estimate crack time, 
and prepares safe lookups against the Have I Been Pwned breach database.


## Features
- Entropy and strength rating (Very Weak to Very Strong)
- Offline crack_time estimate
- Detects common passwords, including leetspeak (P@sswOrd)
- Delete repeated characters, sequence, keyboard patterns and years
- SHA-1 hashing with k-anonymity: only a 5-character prefix is 
  ever sent to the Have I Been Pwned API , never the password 
- Secure random password generator
- JSON output for use in other tools 


## Build
Requires GCC (MinGW/MSYS2 on Windows).

```
gcc -Wall -Wextra main.c pwcheck.c -o pwcheck -lm
```

## Usage

```
pwcheck.exe             hidden password prompt (recommended)
pwcheck.exe --password PW     check PW (saved in shell history, testing only)
pwcheck.exe --hash        also print the SHA-1 and 5-char prefix
pwcheck.exe --range-file FILE   check saved HIBP range response
pwcheck.exe --wordlist FILE    common password list
pwcheck.exe --json      machine-readable output
pwcheck.exe --generate LEN   secure random password(8-256 chars)
pwchech.exe --help
```

Exit codes: 0 = Ok, 1 = Weak or Breached, 2 = usage error.


## Example
```
>pwcheck.exe --password "abc123"
Strength: Very Weak[_______]
Length: 6 Entropy: 6.1 bits
Cracking: instantly (offline, fast hash)
```

## How it works
[2-3 sentenses: entropy = length x log2(character set size), then
penalties for pattern and common passwords.]


## Privacy
The password is never stored or sent anywhere. For breach lookups,
only the first 5 characters of the SHA-1 hash are used.

## Author
License under the MIT License. See the LICENSE file.

[JUMA SAMSON], Egerton University
