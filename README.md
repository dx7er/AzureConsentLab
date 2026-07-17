# AzureConsentLab

**A purple-team lab for the OAuth Illicit Consent Grant attack in Microsoft Entra ID (MITRE ATT&CK [T1528](https://attack.mitre.org/techniques/T1528/)).**

End-to-end walkthrough of the attack against an isolated Altered Security CARTP tenant, paired with Microsoft Sentinel detections, a hardening playbook that demonstrates the same attack failing against the hardened baseline, an audit CLI for enumerating risky consents in any tenant, and a compliance mapping to MCBS, CIS Azure Foundations Benchmark, NIST 800-53 and ISO 27001.

Built as a portfolio piece for cloud security engineering and GRC roles. Author: [Syed Muhammad Saqlain (dx73r)](#author).

**Start here:** [`docs/writeup.md`](docs/writeup.md). The rest of the repository is the executable evidence that backs it up, added phase by phase.

> **Ethics.** Everything documented here was performed inside an isolated Altered Security training tenant. Running the same techniques against a tenant you do not own is unauthorised access under the UK Computer Misuse Act 1990 and equivalent legislation elsewhere. See [SECURITY.md](SECURITY.md).

---

## Why this matters

The Illicit Consent Grant attack does not require a vulnerability, a CVE, or a credential. The victim signs in to the real `login.microsoftonline.com`, sees a real Microsoft consent screen, and clicks Accept. The attacker walks away with an access token and a 90-day refresh token. Passwords, MFA, and every URL-bar check the user was trained to perform all pass cleanly.

Microsoft's own January 2024 breach ([Midnight Blizzard](https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/)) used this class of persistence. Most tenants leave the relevant consent settings at their permissive defaults.

---

## Attack in five lines

1. Attacker registers a multi-tenant app in their own Entra ID tenant with delegated Graph permissions the user can consent to without admin approval (`User.Read`, `User.ReadBasic.All`, and `offline_access` for a refresh token).
2. Attacker sends the victim a link to the real `login.microsoftonline.com` OAuth authorize endpoint with the attacker's `client_id` and `redirect_uri`.
3. Victim authenticates to Microsoft, sees a real Microsoft consent screen, clicks Accept.
4. Entra ID redirects the victim's browser to the attacker's redirect URI with an authorisation code.
5. Attacker exchanges the code for an access token and a refresh token, then calls Microsoft Graph as the victim for up to 90 days without ever seeing the password or triggering MFA.

Full walkthrough in [`docs/writeup.md`](docs/writeup.md).

---

## Roadmap

The repository ships in phases so each artifact stands on its own. Folders are created when the artifacts inside them are ready, not before.

| Phase | Deliverable | Status |
|---|---|---|
| A | Writeup, README, ethics scope | **Shipped (v0.1)** |
| B | Microsoft Sentinel analytics rules and hunting queries (YAML + KQL) | Planned |
| C | Hardening playbook with Bicep and before/after demonstration | Planned |
| D | `azureconsentlab` audit CLI (Python + Microsoft Graph) | Planned |
| E | Compliance mapping (MCBS, CIS Azure v2.1, NIST 800-53, ISO 27001:2022) | Planned |

Current version: **v0.1**.

---

## Tech stack

- **Cloud:** Microsoft Entra ID, Microsoft 365, Microsoft Graph
- **Detection:** Microsoft Sentinel, Microsoft Defender for Cloud Apps, KQL
- **IaC:** Bicep, PowerShell (`Microsoft.Graph` module)
- **CLI:** Python 3.11+, MSAL, Microsoft Graph SDK for Python
- **Compliance frameworks:** MCBS v1, CIS Microsoft Azure Foundations Benchmark v2.1, NIST 800-53 rev 5, ISO 27001:2022

---

## Author

**Syed Muhammad Saqlain** (dx73r). Aspiring cloud security engineer, currently studying for AZ-500, based in London.

- GitHub: [@dx73r](https://github.com/dx73r)
- LinkedIn: [dx73r](https://www.linkedin.com/in/dx73r/)
- Blog: [dx73r.me](https://dx73r.me)
- Email: `dx73r@protonmail.com`

If you found this useful, I would rather hear about it than get a star. Feedback and hiring conversations equally welcome.
