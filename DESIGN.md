# Design notes

AEGIS-RHIME, K. Hazlewood, first drafted April 2026. Drafted with AI help (Gemini, Claude).

## The problem

Instructions and data reach a language model as the same text, so data can pose as
instructions.

## The idea

Put the authority to act outside the text: in something only the owner holds. A phrase
of the owner's own (the "rhime") unlocks a signing key, and the key, not the wording of
any message, decides what may run.

## What is built

| Part | Method |
|---|---|
| Phrase to key | scrypt (n=2^17, r=8, p=1), random salt |
| Locked files and private key | AES-256-GCM |
| Orders | Ed25519 signature over action, arguments, time and a random id |
| Replay | five minute lifetime, one marker file per used id |
| Enforcement | `Gate`: guarded tools run only from a verified order |

## Ideas not built

The April draft also proposed hardware factors (a biological sensor, a chip fingerprint,
a frequency trigger). None of that exists in this code. A practical first step would be
keeping the signing key in a hardware security key or TPM.
