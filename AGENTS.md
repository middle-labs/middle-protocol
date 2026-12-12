## Code Review Rules

- Check that changes to settlement preserve signer requirements, replay protection and escrow balances. Keep marketplace administration separate from program upgrade authority.
- For changes to signed messages, compare the Rust and TypeScript encodings against the shared fixtures. Check that tests cover both valid messages and rejected mutations.
- Check that the receipt verifier stays offline and reports only what the supplied evidence proves. Flag changes that expose prompts, replies or keys in logs or receipts.
- Follow [SECURITY.md](SECURITY.md) for private disclosure. Keep unpatched vulnerability details, reproduction steps and sensitive data out of public review comments.
