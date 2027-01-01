---
title: AS-REP Roasting, Abusing Accounts Without Kerberos Pre-Authentication
date: 2027-01-02 00:00:00 +0100
categories: [Tutorials, Active Directory]
tags: [active-directory, kerberos, as-rep-roasting, impacket]
description: How AS-REP Roasting works, why Kerberos pre-authentication ends up disabled in real environments, and how to request and crack AS-REP hashes with Impacket.
---

## What Is AS-REP Roasting

AS-REP Roasting is a Kerberos attack that targets domain accounts with Kerberos
pre-authentication disabled. An attacker can request an AS-REP response for a vulnerable
account and attempt to crack it offline.

## Why Would Pre-Authentication Ever Be Disabled

1. Some old software needs it for backward compatibility. That software doesn't know how
   to properly generate the encrypted timestamp that modern Kerberos pre-authentication
   requires.
2. A system administrator under pressure disables it as a quick fix.

## Setting Up a Vulnerable Account (Lab Example)

Now that we know what AS-REP Roasting is and why pre-authentication gets disabled, let's
see an example.

In this example we're going to use the account `jack.russel` and disable its Kerberos
pre-authentication: `Properties -> Account -> Account options -> Do not require Kerberos
preauthentication`.

![Do not require Kerberos preauthentication checked on jack.russel](/assets/as-rep-roasting/01-pre-auth-disabled.png)

## Requesting the Hash With Impacket

This vulnerability can only be exploited if we have valid credentials or a list of valid
usernames.

### With a list of usernames

If we don't have valid creds yet, but we do have a list of candidate usernames, we can
spray `GetNPUsers` against all of them at once:

```
impacket-GetNPUsers lab.local/ -dc-ip 192.168.1.116 -usersfile users.txt -outputfile hashes.txt -request
```

Most of the accounts in the list come back with `doesn't have UF_DONT_REQUIRE_PREAUTH
set`, meaning pre-authentication is enabled for them and they're not exploitable this way.
`mad.titan` comes back with `KDC_ERR_C_PRINCIPAL_UNKNOWN`, meaning that username doesn't
exist in the Kerberos database at all. `jack.russel`, the account we just configured,
comes back with a crackable AS-REP hash (`$krb5asrep$23$jack.russel@LAB.LOCAL:...`), which
gets written to `hashes.txt`.

![GetNPUsers run against a list of usernames, jack.russel returns a hash](/assets/as-rep-roasting/02-userslist.png)

### With valid credentials

If we already have a valid low-privileged credential, we don't need a usernames file at
all, Impacket will enumerate the domain for us:

```
impacket-GetNPUsers 'lab.local/peter.parker:Spiderman123!' -dc-ip 192.168.1.116 -request
```

This returns the same result for `jack.russel`, along with some extra account info
(`MemberOf`, `PasswordLastSet`, `LastLogon`, `UAC`), plus the AS-REP hash ready to crack.

![GetNPUsers run with valid credentials, jack.russel returns a hash](/assets/as-rep-roasting/03-validcreds.png)

## Cracking the Hash

The hash format is `$krb5asrep$23$...`, which corresponds to hashcat mode `18200`:

```
hashcat -m 18200 hashes.txt rockyou.txt
```

If `jack.russel`'s password is weak, it cracks offline with no further interaction with
the domain controller needed.

## Mitigations

- Audit the domain for accounts with `Do not require Kerberos preauthentication` set
  (the `DONT_REQ_PREAUTH` bit on `userAccountControl`), PowerView, BloodHound, and a plain
  LDAP search can all surface this.
- Don't disable pre-authentication unless there's a genuine legacy compatibility reason,
  and treat it as a temporary exception, not a permanent fix.
- Any account that must keep it disabled should have a long, random password so the
  AS-REP hash resists offline cracking even if it's captured.
