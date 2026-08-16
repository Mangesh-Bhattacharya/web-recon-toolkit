# 🔒 Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| main    | ✅ Yes    |

## 🚨 Reporting a Vulnerability

1. **Do not disclose publicly** – Do not open a public issue for a security vulnerability.
2. **Use GitHub's private advisory flow** – Go to this repository's **Security** tab →
   **Report a vulnerability** to open a private security advisory with the maintainer.
3. **Provide a detailed description** – Include steps to reproduce, potential impact, and
   any suggested mitigation.
4. **Wait for a response** – Reports will be acknowledged within 48 hours and triaged for a fix.

## Scope Notes

This is an offensive-security reconnaissance tool that orchestrates Nmap, ffuf, and Nuclei
against a user-supplied target. It is intended for authorized testing only — see the
Disclaimer in the README. Security reports about the tool itself (e.g. command injection
via target/wordlist arguments, unsafe subprocess usage) are welcome and in scope; misuse of
the tool against unauthorized targets is a legal, not a project-security, matter.
