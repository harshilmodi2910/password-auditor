# password-auditor

Scores a password, gives rough brute force times, and tells you if a hash uses an algorithm that is a bad choice for storing passwords. Works from the command line or a local web page.

It only estimates. It can't crack anything or turn a hash back into a password.

![Password tab with the result for Summer2019!](docs/ui-password.png)

## Running it

You need Python 3.10 or newer and nothing else.

```
python -m auditor                  # asks for a password, hidden
python -m auditor --hash HASH      # checks a hash
python -m auditor --serve          # opens the web page
```

Other options:

- `--stdin`: read the password from standard input
- `--password PW`: pass it directly (ends up in your shell history, so it prints a warning)
- `--prompt`: ask for a password even when `--hash` is given
- `--algorithm NAME`: say what the hash is instead of detecting it
- `--wordlist FILE`: use your own common password list
- `--json`: JSON output
- `--port N`: port for `--serve`, default 8765
- `--no-browser`: don't open the browser with `--serve`

## Web UI

The page runs at http://127.0.0.1:8765 and does the same checks as the command line. It sends what you type to a Python process on your own computer, which doesn't save or log it. Don't put it on a network, I only built it for local use.

![Hash tab with the result for an MD5 hash](docs/ui-hash.png)

## Scoring

| Part | Points | Detail |
| --- | --- | --- |
| Length | 40 | Full at 16 characters |
| Variety | 30 | 7.5 each for lowercase, uppercase, digits, symbols |
| Patterns | 10 | Minus 5 each for repeats (`aaa`) and sequences (`abc`) |
| Distinct characters | 20 | Full at 12 different characters |

Passwords on the common list are capped at 10, under 6 characters at 24, and under 8 at 44.

I picked these weights myself, there is no study behind them. I tried entropy first, but it rates `Password1!` highly and that is one of the first things an attacker would try. So the score uses rules, and entropy style math is only used for the time estimates.

## Time estimates

Half of all possible combinations divided by a guess rate. The rates go from 100 guesses per hour (online, rate limited) to 10 billion per second (offline, fast hash). They are round numbers I chose, not measurements.

## Hashes

- **Broken:** MD5, SHA-1, NTLM, LM, md5crypt
- **Wrong tool for passwords:** SHA-224, SHA-256, SHA-384, SHA-512
- **OK, check the parameters:** bcrypt, scrypt, Argon2, PBKDF2, sha256crypt, sha512crypt

bcrypt with cost under 10 and PBKDF2 under 100,000 iterations also count as the wrong tool. Those limits are mine, not official ones. Plain hex hashes are guessed from their length, and if more than one fits, the worst rating is used.

## Limitations

- It doesn't know about words, names, dates or keyboard patterns. `Summer2019!` gets 84 (Good) and a real attack would find it much faster than the estimate says.
- The common list only catches exact matches, ignoring case.
- SHA-3, BLAKE2, `hash:salt` pairs and MySQL hashes aren't recognized.

If you need this for something real, use [zxcvbn](https://github.com/dropbox/zxcvbn).

## Tests

```
pip install -r requirements.txt
python -m pytest
```

There are 42, and GitHub Actions runs them on Python 3.10 to 3.12.

## License

MIT. The common password list is from [SecLists](https://github.com/danielmiessler/SecLists), also MIT.
