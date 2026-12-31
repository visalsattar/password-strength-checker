# Learning notes

How each part of the code works, and why it is written that way.

## The constants

```python
MIN_LENGTH = 8
MIN_DIFFERENT = 5
MAX_ENDING = 6  # a longer ending may be random, so it is not ignored
SWAPS = str.maketrans("@430!1$57", "aaeoiisst")
WORDLIST = Path(__file__).with_name("common_passwords.txt")
```
`str.maketrans` builds a character map: each character in the first string is replaced by the one in the same place in the second. `Path(__file__)` is the path of this script. `.with_name(...)` swaps the file name, so the wordlist is always found next to the script, whatever folder you run it from. A plain `"common_passwords.txt"` would only work if you ran the script from its own folder.

## `load_common(path=WORDLIST)`

```python
return {line.strip().lower() for line in path.open(encoding="utf-8", errors="ignore") if line.strip()}
```
Read inside out:
- `path.open(...)` yields the file one line at a time. `errors="ignore"` skips bytes that aren't valid UTF-8 instead of crashing. Leaked-password lists often contain junk bytes.
- `line.strip()` removes the newline and surrounding spaces.
- `.lower()` stores every entry in lowercase, so the check can be case-insensitive.
- `if line.strip()` skips empty lines.
- The `{...}` braces build a **set**. Checking `x in some_set` takes the same time whether the set holds 10 or 10 million items (a hash lookup). A list would scan every entry.

```python
except FileNotFoundError:
    print(f"Warning: {path.name} not found, leaked-password check disabled.")
    return set()
```
If the wordlist is missing, the tool keeps working without that check. This is **fail-open**: a missing file silently makes the tool weaker. It's acceptable for a learning CLI. In a real login system you'd fail closed (refuse to run) so nobody can weaken the checks by deleting a file.

## `is_common(password, common)`

```python
word = password.lower()
base = word.rstrip("0123456789!@#$%^&*()-_=+.,?")
forms = {word, word.translate(SWAPS)}
if len(word) - len(base) <= MAX_ENDING:
    forms |= {base, base.translate(SWAPS)}
return not forms.isdisjoint(common)
```
Attackers change leaked words in predictable ways, so the check undoes the two most common changes:
- `translate(SWAPS)` turns `@` back into `a`, `0` into `o`, and so on. `P@ssw0rd` becomes `password`.
- `rstrip(...)` removes digits and symbols from the end. `password2026!` becomes `password`.

The ending is removed before the swaps are undone. The other way round, the `!` in `P@ssw0rd!` would become an `i` and stay. `MAX_ENDING` stops the check from ignoring a long ending, which may be random and add real strength. `isdisjoint` is true when two sets share nothing, so `not` means "at least one form is in the list".

## `check(password, common=frozenset())`

```python
classes = {
    "lowercase letter": any(c.islower() for c in password),
    "uppercase letter": any(c.isupper() for c in password),
    "number": any(c.isdigit() for c in password),
    "symbol": any(not c.isalnum() for c in password),
}
```
For each character type, `any(...)` stops at the first match and returns `True` or `False`. "Symbol" means anything that isn't a letter or digit, so a space and an emoji both count. The keys are written as readable phrases on purpose: they're reused in the tips.

`common=frozenset()` is the default. An empty frozenset is immutable, so it's safe as a default argument. A mutable default like `[]` or `set()` is shared between calls, a classic Python bug.

```python
pool = 26 * classes["lowercase letter"] + 26 * classes["uppercase letter"] + 10 * classes["number"] + 33 * classes["symbol"]
```
`bool` is a subclass of `int`: `True` is 1 and `False` is 0. So `26 * True` is 26 and `26 * False` is 0. The pool is how many different characters an attacker would have to try per position. 33 is the number of printable ASCII symbols including space (95 printable characters minus 62 letters and digits).

```python
entropy = round(len(password) * math.log2(pool), 1) if pool else 0.0
```
Entropy in bits = length × log2(pool). Each bit doubles the number of guesses. The `if pool` guard avoids `log2(0)`, which raises an error for an empty password. This number assumes every character was picked at random. Humans don't pick that way, so it **overestimates** real strength. `Password2026!` shows 85 bits but falls to a basic cracking rule in seconds.

```python
tips = [f"Add at least one {name}." for name, present in classes.items() if not present]
```
One tip for every missing character type.

```python
if len(password) < MIN_LENGTH:
    return "Weak", 0, entropy, [f"Use at least {MIN_LENGTH} characters (yours has {len(password)})."] + tips
if is_common(password, common):
    return "Weak", 0, entropy, ["This password is on, or built from, a public leaked-password list. Pick a different one."]
if len(set(password.lower())) < MIN_DIFFERENT:
    return "Weak", 0, entropy, [f"Use at least {MIN_DIFFERENT} different characters."]
```
Three early exits, cheapest first. For a leaked password the only tip is "pick another one". Adding a symbol to `password1` doesn't fix it, and the tips shouldn't suggest it does. `set(...)` keeps one copy of each character, so its length is the number of different characters.

```python
score = sum(classes.values()) + (len(password) >= 12) + (len(password) >= 16)
```
`sum` of the four booleans counts the character types (0–4). Each length comparison is also a boolean, worth 0 or 1. Maximum score: 6.

```python
if len(password) < 12:
    tips.append("Use 12 or more characters; length adds the most strength.")
label = "Strong" if score >= 5 else "Medium" if score >= 3 else "Weak"
return label, score, entropy, tips
```
A chained conditional expression, read left to right.

## `main()`

```python
common = load_common()
```
The wordlist is loaded once, not once per password.

```python
password = getpass("Password: ")
if not password:
    break
```
`getpass` turns off terminal echo, so the password never appears on screen or in scrollback. An empty line ends the loop. If the terminal can't hide input (some IDE consoles), `getpass` prints a `GetPassWarning` and falls back to visible input. Run it in a real terminal.

```python
del password
```
This only removes the name `password`. The string object stays in memory until Python reuses that memory, and Python strings are immutable, so you can't overwrite them. The README states this as a known limit.

## Attacker's view: what is caught and what still gets through

Attackers don't only try the list. They apply rules to every entry: capitalise the first letter, append a year, add `!`, swap `a` for `@`. The first version of this checker only blocked exact matches, so it rated `Password2026!` Strong.

| Password | First version | Now | Why |
|---|---|---|---|
| `Password2026!` | Strong | Weak | Leaked word plus a short ending |
| `Aaaaaaaaaaa1!` | Strong | Weak | Only 3 different characters |
| `Summer2026!` | Medium | Weak | Leaked word plus a short ending |
| `P@ssw0rd!` | Medium | Weak | Leaked word after undoing the swaps |
| `SunshineMonkey1!` | Strong | **Strong** | Two leaked words joined together. Still missed. |

**Lesson:** composition rules (upper + digit + symbol) push people toward predictable patterns and reward them. NIST's password guidance (SP 800-63B) advises against composition rules and recommends checking against breached-password lists instead. What would help next:
1. A real estimator such as `zxcvbn`, which also models joined words, sequences and keyboard patterns.
2. A much larger breach corpus, e.g. the Have I Been Pwned k-anonymity API.

## Design questions

**1. Why check against a leaked-password list instead of only enforcing complexity rules?**
Attackers try leaked passwords first because people reuse them. `P@ssword1` satisfies every complexity rule and is still an easy guess. A blocklist stops the passwords attackers actually try. Complexity rules only change how a password looks.

**2. The entropy estimate for `Password2026!` is 85 bits. Is it that strong?**
No. The formula assumes random characters. This password is a leaked word, a year and `!`, one of the first patterns that rule-based cracking tries. That is why the rating doesn't use the entropy number, and why the leaked-word check runs first.

**3. Does `del password` remove the password from memory?**
No. `del` removes the variable name. The string object stays in memory until Python reuses that space, and strings are immutable, so they can't be overwritten. A memory dump or core file could still contain it. Handling secrets properly means a mutable buffer (`bytearray`) that you zero after use, or a lower-level language with explicit memory control.
