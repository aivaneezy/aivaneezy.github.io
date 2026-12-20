---
title: "Shadow Credentials: Abusing GenericWrite for Domain Account Takeover"
date: 2026-12-20
categories: [Tutorials, Active Directory]
tags: [shadow-credentials, genericwrite, pkinit, acl-abuse, bloodhound, certipy]
description: How a GenericWrite permission over a user object can be abused to inject a rogue key pair into msDS-KeyCredentialLink and take over the account via PKINIT, with a hands-on lab example.
---

## Background: Windows Hello for Business and PKINIT

Windows Hello for Business replaces passwords with public/private key pairs. The user keeps the private key on their device, and Active Directory stores the matching public key in a hidden attribute on the user object called `msDS-KeyCredentialLink`.

Authentication happens through certificates rather than a password check. Kerberos uses this public key via a protocol called **PKINIT** (Public Key Cryptography for Initial Authentication) instead of validating a password hash.

This is powerful when it works as intended. It also opens up an attack path if an attacker can write to that attribute on someone else's account.

## Lab Setup

In this example we'll use two users:

- **Peter Parker** — the account we already have credentials for
- **Wade Wilson** — the target account we want to take over

![Active Directory Users and Computers, showing Peter Parker and Wade Wilson in the Users container](/assets/shadow-creds/01-ad-users-computers.png)

### Granting GenericWrite (for the lab)

To simulate a real-world misconfiguration, we give Peter Parker a `GenericWrite` permission over Wade Wilson's account:

1. Open **Wade Wilson's Properties**.

   ![Right-clicking Wade Wilson and opening Properties](/assets/shadow-creds/02-properties-context-menu.png)

2. Go to the **Security** tab → **Advanced** → **Add** → select a principal (in our case, **Peter Parker**).

   ![Wade Wilson's Properties dialog with the Security tab highlighted](/assets/shadow-creds/03-wade-wilson-security-tab.png)

3. Check **Write all properties**, then save.

   ![Permission entry for Wade Wilson: principal set to Peter Parker, Write all properties checked](/assets/shadow-creds/04-permission-entry-genericwrite.png)

Peter Parker now has `GenericWrite` over Wade Wilson.

## Why This Is Exploitable

This isn't a software bug — it's a **misconfigured access control (ACL)**. The attacker (Peter Parker) has been granted `GenericWrite`/`WriteProperty` permissions over the target (Wade Wilson), whether through insecure OU inheritance or a permission applied directly to the user object.

`GenericWrite` lets its holder modify most properties on the target object — including `msDS-KeyCredentialLink`, the attribute that stores Windows Hello for Business public keys. That's the attack surface.

BloodHound confirms the relationship clearly:

![BloodHound graph showing Peter Parker has a GenericWrite edge to Wade Wilson](/assets/shadow-creds/05-bloodhound-genericwrite.png)

## How the Attack Works

1. The attacker generates a rogue key pair (a public and private key). Since we have `GenericWrite` over the target user, we can inject our rogue **public** key into that user's `msDS-KeyCredentialLink` attribute in Active Directory, while keeping the matching private key for ourselves.

2. **Certipy** can generate this rogue key pair and perform the injection in a single command:

   ```bash
   certipy shadow auto -u 'peter.parker' -p 'Spiderman123!' -account 'wade.wilson' -dc-ip dc01.lab.local -ns 192.168.1.116
   ```

   ![Certipy shadow auto generating a rogue key pair, injecting it into Wade Wilson's account, and recovering his NT hash](/assets/shadow-creds/06-certipy-shadow-auto.png)

3. Exploiting the write permission, Certipy sends an LDAP request to the Domain Controller that injects the rogue public key into Wade Wilson's `msDS-KeyCredentialLink` attribute.

4. The attacker then authenticates as Wade Wilson using the private key via PKINIT. Because the DC sees a matching public key on Wade Wilson's account, it approves the login and issues a TGT — from which the account's NT hash can be recovered.

The output above shows exactly that: Certipy generates the certificate, injects the key credential, authenticates as `wade.wilson@lab.local`, and retrieves the NT hash:

```
274365be5926118458b12258d8996dd5
```

From here, that hash can be used directly for Pass-the-Hash, or to request a TGT and move on to whatever Wade Wilson has access to.
