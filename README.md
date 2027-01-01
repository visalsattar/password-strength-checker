# Password Strength Checker

A command-line tool that rates a password **Weak**, **Medium** or **Strong** and tells you how to improve it. A small personal project.

## How it rates a password

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 260}}}%%
flowchart TD
    A(["Password typed (hidden)"]) --> Q1["<b>1. Shorter than<br/>8 characters?</b>"]
    Q1 -->|No| Q2["<b>2. Leaked password?</b><br/>On the 10,000 list, even<br/>after undoing swaps<br/>or a short ending"]
    Q2 -->|No| Q3["<b>3. Fewer than 5<br/>different characters?</b>"]
    Q3 -->|No| P["<b>4. Add up the score</b><br/>+1 per character type<br/>+1 for 12+ characters<br/>+1 for 16+ characters"]
    Q1 -->|Yes| W["<b>Weak</b>"]
    Q2 -->|Yes| W
    Q3 -->|Yes| W
    P -->|0 to 2| W
    P -->|3 to 4| M["<b>Medium</b>"]
    P -->|5 to 6| S["<b>Strong</b>"]

    classDef step fill:#1f3a5f,stroke:#58a6ff,color:#ffffff
    classDef bad fill:#8e1519,stroke:#ff7b72,color:#ffffff
    classDef warn fill:#7a4b00,stroke:#e3b341,color:#ffffff
    classDef good fill:#14532d,stroke:#56d364,color:#ffffff
    class Q1,Q2,Q3,P step
    class W bad
    class M warn
    class S good
```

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
