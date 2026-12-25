# AEGIS-RHIME

A small guard against prompt injection, plus phrase-locked files.

An AI agent reads web pages, mail and documents. Any of them can contain text that looks
like an order. AEGIS-RHIME does not try to spot that text. Instead, tools that send,
delete, pay or share run only from an order signed by the owner, with exactly the action
and arguments that were signed.

## Try it (Python 3.9+)

    pip install cryptography
    python test_aegis.py
    python example_agent.py

On Windows you can double-click `RUN TEST.cmd`.

## Use it

    python aegis_rhime.py init
    python aegis_rhime.py order send_file to=me@example.com name=notes.txt > order.json
    python aegis_rhime.py check order.json
    python aegis_rhime.py lock FILE
    python aegis_rhime.py unlock FILE.locked

In Windows PowerShell 5, write the order with `| Set-Content -Encoding ascii order.json`.

In an agent, register each tool with `@gate.open_tool` or `@gate.guarded_tool`, give the
model only `gate.call`, and run signed orders with `gate.run`. See `example_agent.py`.

## Limits

- The model can still be misled. The gate limits what a misled model can do through it.
- Any other path to the same action (a shell, a browser, another connector) bypasses it.
- An open tool must be truly harmless. A tool that fetches any URL can leak data.
- Keep the phrase, the signing step and the public key out of the agent's reach.
- Someone who controls your computer can get past it.
- No outside security review has been done.

## Licence

Copyright 2026 K. Hazlewood. No licence is granted yet.
