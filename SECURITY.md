# Security Policy

## Scope
A read-only analyser for firewall policy files. It does not connect to firewalls or change rules.

## Reporting
Open an issue, or contact the owner privately if the report includes a real policy. Do not post real rule sets or addresses publicly.

## Controls in this build
- Imports capped at 512 KB; every field validated; IPv4 only; rule count limited.
- Packet checks refuse non-IPv4 addresses and missing ports.
- Strict Content-Security-Policy, `nosniff`, `X-Frame-Options: DENY`.
- UI renders all policy text with `textContent`.
- Loopback binding in the documented run command.

## Known gaps
No authentication or audit log; in-memory storage; the analyser trusts the policy file's content for intent.
