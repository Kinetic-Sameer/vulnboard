# 0007: New passwords are checked against Pwned Passwords

Status: accepted

## Context

A long password is still weak if it is already in a list from a data breach, because
those lists are the first thing attackers try. NIST's password guidance (SP 800-63B)
asks for this check, and for no rules about symbols or capitals.

Until now nobody could change their password either, so a page for that comes with it.

## Decision

`PwnedPasswords` in the API asks the Pwned Passwords range API when a password is set
by the seed command, or changed on the account page.

- **The password stays here.** The API hashes it with SHA-1, sends the first 5
  characters of the hash, and looks for the rest in the answer. SHA-1 is how that list
  is indexed. Passwords are still stored with argon2id.
- **The answer is padded**, so its size says nothing about how many matches there were.
- **If the service is down, the password is allowed** and a warning is logged, with no
  part of the password or its hash. The slow hash and the sign-in limit still protect
  the account, and someone replacing a leaked password should not have to wait.
- **The current password is needed** to change it, with 10 attempts per user in 15
  minutes.
- **Off in the public demo.** With `DEMO_MODE=true` everyone shares the same accounts,
  so one visitor could lock out the rest. The API refuses the change and the page
  says so. The demo password is public anyway, so the seed does not check it there.

## Alternatives

- Download the whole list. It is tens of gigabytes and needs updating.
- Ask from the browser. It would open `connect-src` to another host, and the API would
  have to trust the browser's answer.
- Refuse the change when the service is down. One outside service would then decide
  whether people can secure their accounts.

## Consequences

- Changing a password does not sign out other devices. Sessions are signed tokens that
  the API does not look up, so they last until they expire, 8 hours at most by default.
  Ending them early would need a lookup on every request.
