# log-secret-redactor-fast

[![make.fun · u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/madinzgod/log-secret-redactor-fast/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/madinzgod/log-secret-redactor-fast/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

Fastest log secret redactor for the
[make.fun bounty](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f):
mask API keys (`[KEY]`), email addresses (`[EMAIL]`) and 16-digit card
numbers (`[CARD]`) in that order, leaving every other byte untouched.

The log is treated as raw bytes (the patterns name only ASCII, so
non-ASCII UTF-8 passes through byte-exact). Keys and emails are found by
anchoring on a rare byte (`k_` / `@`) and checking only the
neighbourhood; cards use the brief's exact regex on a latin1 view of the
bytes, so match offsets are byte offsets.

## Run it

```sh
node main.ts
```

Reads the one file in `/input` (`MAKEFUN_INPUT_DIR` overrides) and writes
the sanitized log to `/output` (`MAKEFUN_OUTPUT_DIR` overrides) with the
same base name and a `.out` extension.
