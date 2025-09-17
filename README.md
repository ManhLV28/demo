# Demo: Demonstrating the Issue with Parsing Wallet Signatures for TAP Hash Verification

This project demonstrates the issue where parsing a wallet signature (e.g., from Bitcoin wallets like Unisat) into r, s, v components cannot be used to verify a TAP hash. The demonstration shows why signatures created for "Bitcoin Signed Message" do not verify against TAP's required hash due to differences in pre-processing and encoding.

## Issue: Cannot parse wallet signature to r, s, v to verify TAP hash

## Reasons

1. **Different signing pre-processing**
   - Bitcoin wallets (e.g., Unisat) use "Bitcoin Signed Message": before signing, they compute `magicHash = doubleSHA256(prefix || message)`.
   - TAP requires signing a different hash: `TAP hash = SHA256(JSON.stringify(message) + salt)`.

2. **Different signature encoding**
   - Bitcoin wallets output signatures as compact 65-byte (header byte + r(32) + s(32)), then encode to base64.
   - TAP expects signatures stored as r, s, v fields (or hex/decimal).

## Consequences

- Parsing a wallet signature (compact 65-byte) into r, s, v only changes representation, not the signed values.
- That signature only verifies against the hash it was created for (magicHash).
- A signature created on magicHash will not verify for the TAP hash (`SHA256(JSON+salt)`) because z (the numeric input to ECDSA derived from the hash) is different.


