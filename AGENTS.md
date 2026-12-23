# Redline Agent Rules
- Never mark a vulnerability CONFIRMED without a captured reproduction test artifact.
- Never mark a patch VERIFIED unless the exploit test fails on the patched target AND existing tests pass.
- Redact secrets, bearer tokens, connection strings, and private keys before saving logs.
- Prefer small, reviewable diffs over broad rewrites.
- Always run pytest/typechecks after edits and report exact pass/fail counts.
