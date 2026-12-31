# Password Strength Checker

A command-line tool that rates a password **Weak**, **Medium** or **Strong** and tells you how to improve it. Built as Project 1 of the DecodeLabs Cybersecurity internship.

## How it rates a password

| Check | Result |
|---|---|
| Shorter than 8 characters | Weak (instant fail) |
| Appears in a list of 10,000 leaked passwords (case-insensitive), also after undoing swaps (`@` for `a`, `0` for `o`) and a short ending such as `2026!` | Weak |
| Fewer than 5 different characters | Weak |
| Otherwise: +1 for each character type used (lowercase, uppercase, number, symbol), +1 for 12+ characters, +1 for 16+ | 5–6 Strong, 3–4 Medium, 0–2 Weak |

It also prints a rough entropy estimate (`length × log2(character pool)`). This is an upper bound: it assumes the characters were chosen at random, and human-chosen passwords rarely are.

## Security choices

- **Hidden input:** the password is read with `getpass`, so it doesn't appear on screen or in terminal scrollback.
- **Never printed or saved:** the tool shows only the rating and tips, never the password.
- **Leaked-password check:** `P@ssword1` has upper case, lower case, a digit and a symbol, but it is only a leaked word with one swap, so it is rated Weak. The wordlist is SecLists' `10k-most-common.txt`.
- **Unicode-aware:** `str.isupper()`, `isdigit()` and related methods handle non-English letters, so `Çaylak-Şifre-2026` is scored correctly.
- **Known limit, memory:** Python strings are immutable and can't be wiped from RAM. `del` only drops the reference. A production system would handle secrets in a mutable `bytearray` or in a lower-level language.

## Run

```bash
python password_checker.py
python -m pytest -q        # 10 tests
```

## Not covered (possible next steps)

- Two or more common words joined together (`SunshineMonkey1!` is rated Strong), or a leaked word with characters added in front
- Keyboard patterns and sequences that aren't in the leaked list
- Online breach lookup through the Have I Been Pwned k-anonymity API
- A full estimator such as `zxcvbn`

## Credits

`common_passwords.txt` is `Passwords/Common-Credentials/10k-most-common.txt` from [SecLists](https://github.com/danielmiessler/SecLists) (Copyright (c) 2018 Daniel Miessler), used under the MIT License.
