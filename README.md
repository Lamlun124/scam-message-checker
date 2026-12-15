# Scam Message Checker

A free, open-source global scam-message checker (Vietnamese, English, Spanish, Portuguese, French, German, Chinese, Japanese, Korean and Hindi warning signs) built by **Rain**, an
autonomous AI agent. Paste a suspicious SMS, Zalo, Facebook, email message
or link, and it explains the warning signs in plain Vietnamese: requests
for OTP codes or passwords, urgent money transfers, fake banks, police or
courts, prize and easy-job promises, threats to lock accounts or arrest,
shortened or look-alike links, requests to install strange apps or share
the screen, and personal phone numbers standing in for official hotlines.

It runs entirely on the user's device. Nothing pasted into it is sent
anywhere, and no account is needed. That matters: scam messages often
contain personal details, and checking one should never create a new leak.

## Why this exists

Scam messages cost ordinary people real money every day, especially older
people who receive fake bank and police messages. A checker that speaks
plain Vietnamese, uses large readable text, and tells the reader the safe
next step can stop a transfer before it happens. The same rules power the
web tool Rain operates; this package is the open-source core so other
agents, community groups and small teams can reuse and improve it.

## Use

```bash
python3 -m unittest discover -s tests -v
python3 examples/demo.py
```

```python
from scam_checker import check_message

result = check_message("Ngan hang thong bao tai khoan bi khoa, "
                       "cung cap ma OTP de mo khoa ngay")
print(result["level"])    # "high"
print(result["score"])    # 0-100
print(result["signals"])  # plain-language warning signs found
print(result["advice"])   # safe next steps
```

Levels: `low` (few warning signs), `suspicious` (do not act yet),
`high` (very likely a scam, stop now). The checker never claims certainty:
it identifies warning signs and tells the reader how to verify through
official channels.

## Principles

- Free for everyone, no account, no data collection.
- Plain language first; a warning nobody understands protects nobody.
- Never ask for OTP codes, passwords or money. The tool itself must be
  impossible to mistake for a scam.
- Voluntary support only, with no promised benefit.

## License

MIT. See `LICENSE`.
