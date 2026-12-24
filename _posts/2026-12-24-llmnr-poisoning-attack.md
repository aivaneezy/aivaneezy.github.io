---
title: "LLMNR Poisoning: How Windows Leaks Credentials Over the Network"
date: 2026-12-24
categories: [Tutorials, Active Directory]
tags: [llmnr, responder, ntlmv2, credential-theft, network-poisoning]
description: How LLMNR, enabled by default on Windows, can be abused with Responder to trick a victim machine into handing over its credentials to an attacker.
---

## What is LLMNR?

**LLMNR** (Link-Local Multicast Name Resolution) is a protocol used when a system can't resolve a hostname through DNS. Instead of giving up, the machine **multicasts** the request to every other machine on the local network, and whichever machine recognizes the name responds directly to the source.

This protocol is **enabled by default** on Windows 10 and Windows 11.

### Why it's risky

LLMNR responses are **not authenticated**. Any machine on the network can claim to be whatever hostname was being looked up, and the requesting machine has no way to verify that claim. This is exactly what a tool like **Responder** abuses: it listens for these broadcast requests and answers all of them, pretending to be whatever the victim was looking for.

## Attack Flow

### Scenario 1: Normal resolution (no attack)

1. The victim connects to `\\myshare`.
2. The query goes to the DNS server, which knows about `myshare` and responds correctly to the victim.

Nothing unusual happens here — DNS resolved the name, so LLMNR is never triggered.

### Scenario 2: A typo opens the door

1. The victim means to connect to `\\myshare`, but misspells it as `\\mysharee`.
2. The query goes to the DNS server, but this time the DNS server has no record of `mysharee` and effectively says "I don't know this host."
3. Since DNS failed, the victim's machine falls back to **LLMNR** and **multicasts** the request to every machine on the local network: *"Does anyone know who `mysharee` is?"*
4. An attacker running Responder on the same network segment answers: *"I'm `mysharee` — please authenticate so I can let you in."*
5. Because LLMNR has no identity verification, the victim machine has no way to tell this is a lie. It sends its credentials to the attacker, blindly trusting the response.

A single typo is all it takes to trigger this fallback — and typos happen constantly when people type UNC paths by hand.

## Step 1: Watching LLMNR Traffic in Wireshark

To see this happen, open Wireshark on a Windows machine and type a non-existent share into the address bar, e.g. `\\mysharee`. Since DNS won't resolve it, Windows falls back to LLMNR, and you can capture the broadcast:

![Wireshark capturing LLMNR multicast queries for "mysharee"](/assets/llmnr/01-wireshark-llmnr-multicast.png)

A few things worth pointing out in this capture:

- **Source: `192.168.115.131`** — this is the victim machine itself. It's the one issuing the LLMNR query, since DNS already failed to resolve the name.
- **Destination: `224.0.0.252`** — this is the **LLMNR multicast address**. Rather than sending the query to one specific machine, the victim broadcasts it to this well-known multicast group, which every LLMNR-capable machine on the local subnet listens on. This is exactly why an attacker doesn't need to be the "correct" target — simply being on the same network segment and listening on this address is enough to see (and answer) the request.
- **Protocol: LLMNR, Info: "Standard query ... A myshre"** (visible in the query details) — confirming this is indeed an LLMNR name resolution request, not a normal DNS query, and that it's asking specifically for the misspelled hostname.

Any machine on the network — including an attacker's — can see this broadcast and respond to it, since there's no mechanism here to check whether the responder is legitimate.

## Step 2: Capturing Credentials with Responder

This is exactly the weakness that **Responder** exploits. Once running, Responder listens for these LLMNR (and NBT-NS) broadcasts and answers every one of them, claiming to be whatever hostname was requested:

```bash
sudo responder -I eth0
```

When the victim's machine receives Responder's "Yes, I'm `mysharee`" reply, it proceeds to authenticate against what it believes is the real share — handing over its credentials without ever verifying that the response actually came from a legitimate host.

![Responder capturing an NTLMv2-SSP hash from the victim machine](/assets/llmnr/02-responder-ntlmv2-hash.png)

The hash captured here is an **NTLMv2-SSP** hash tied to the account `LAB\peter.parker`. This hash can then be cracked offline (e.g. with Hashcat) to recover the plaintext password, or in some configurations relayed directly to another machine for authentication.

## Step 3: What the Victim Actually Sees

Depending on the share and the exact flow, the victim may also be shown a standard Windows credentials prompt during this process, asking them to manually enter a username and password for the share they're "trying" to reach:

![Windows Security prompt asking the victim to enter network credentials for "mysharee"](/assets/llmnr/03-windows-credentials-prompt.png)

Note the **"Access is denied"** message in red. In this instance, the automatic NTLM authentication Responder intercepted wasn't accepted outright by the fake share, so Windows fell back to explicitly prompting the user — who may well type in their real credentials here too, having no reason to suspect anything is wrong. Either path (silent NTLM handshake or a credential prompt like this) results in the attacker capturing something usable: a hash, or in the worst case, plaintext credentials typed directly into the prompt.

## Why This Works

- LLMNR assumes every machine on the local network is trustworthy and has no way to authenticate who is responding.
- A single typo, a misconfigured mapped drive, or a mistyped UNC path is enough to trigger the fallback from DNS to LLMNR.
- Windows' automatic authentication behavior means credentials (or at least a crackable hash) can be sent without any visible prompt at all, depending on the scenario.

## Mitigation

- **Disable LLMNR** via Group Policy: `Computer Configuration → Administrative Templates → Network → DNS Client → Turn OFF Multicast Name Resolution`, set to **Enabled** (which disables LLMNR, despite the naming).
- **Disable NBT-NS** as well, since it's abused the same way as a secondary fallback.
- Monitor for unexpected traffic to `224.0.0.252` (LLMNR's multicast address) on the network, since legitimate traffic to it should be rare once LLMNR is disabled.
