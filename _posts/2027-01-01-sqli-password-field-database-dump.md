---
title: "How I Found a SQL Injection in a Password Field That Let Me Dump an Entire Database"
date: 2027-01-01
categories: [Bug Bounty, Web]
tags: [sql-injection, boolean-oracle, stacked-queries, plaintext-passwords]
description: A password field that wasn't escaped like every other input, leading to stacked SQL queries, a true/false signal leaked through the app's own error messages, and a way to exfiltrate arbitrary database values through a completely unrelated "my account" endpoint.
---

I was testing `redacted.com` in my spare time, a site that lets athletes register for marathon events. It has two separate registration flows: one for normal athletes, and a second one for team captains ("caposquadra" in Italian).

I registered as a normal athlete first, intercepted the response, and noticed something that immediately caught my attention: the API was echoing back the entire SQL query it had just built from my input. That's not something you see often, and it's usually a gift if anything in that query isn't handled properly. It's what pushed me to start comparing how the two registration endpoints treated their inputs.

## Testing the Athlete Registration First

Since the athlete registration endpoint also echoed the constructed query, I went field by field. Dropping a single quote into the `nome` field came back like this:

```
"query": "INSERT INTO arc_cli_master (nome, ...) VALUES ('Mattia''', ...)"
```

The quote had been doubled into `''`, properly escaped. Same result for every other string field I tried: `cognome`, `societa`, `comune`, `regione`, `cod_fisc`. All clean.

I also tried feeding an expression into one of the integer fields, `ente`, hoping PHP was just trusting it as a string:

```
ente=(SELECT+1)
```

The query echoed back with the raw `(SELECT 1)` still sitting there, but the insert itself failed. Same thing happened with `ente=1+0` and `ente=abs(1)`, only a bare integer ever went through. That field was being validated server-side before it ever reached SQL.

So the athlete registration path was a dead end: properly escaped strings, and a properly validated integer. That's what made me go check the second registration endpoint instead.

## Finding the Actual Bug

The team captain registration endpoint builds a query like this from the POST data:

```sql
INSERT INTO t_caposquadra (email, livello, cod_societa, societa, password)
VALUES ('<email>', '150', '<cod_societa>', '<societa>', '<password>')
```

`email`, `societa`, and `cod_societa` were all escaped the same way the athlete endpoint had been. But when I put a single quote in the `password` field, the query broke:

```
password=Matti@1234!'
```

```json
{
  "message": "Errore nella creazione dell'utenza",
  "query": "INSERT INTO t_caposquadra (...) VALUES ('d1@x.com', '150', '237407', 'Test', 'Matti@1234!'' )"
}
```

Compare that to what happens with a quote in `email`, it gets doubled to `''` and the request still succeeds. In `password`, the quote went in raw. That one field just wasn't being escaped like everything else around it.

## Confirming It's Exploitable

The `livello` field (the captain's privilege level) is hardcoded to `'150'` server-side, so setting `livello=999` directly in the request does nothing. But since the password field wasn't escaped, I could close the string and the tuple early, then append a second row of my own:

```
password=x'),('attacker@x.com','999','237407','Evil Team','Pwned@1234') -- -
```

```json
{
  "message": "Utenza creata<br>L'Utenza sarà attiva entro 24 ore",
  "query": "INSERT INTO t_caposquadra (...) VALUES ('d1@x.com', '150', '237407', 'Test', 'x'),('attacker@x.com','999','237407','Evil Team','Pwned@1234') -- -' )"
}
```

That second row landed in the table with whatever `livello` I wanted. From there, stacking a second statement after a semicolon worked too:

```
password=x'),('d2@x.com','150','237407','s','p'); UPDATE t_caposquadra SET attivo=1 WHERE email='attacker@x.com'; -- -
```

And the app's own response became a boolean oracle for free: reference a column that doesn't exist and you get the "Errore" message, reference a real one and you get "Utenza creata." That alone is enough to blind-enumerate a schema, but I wanted something faster and more direct.

## Getting the Data Out

The injectable endpoint itself never returns a result set, and the usual tricks (`information_schema`, `LIKE`, `GROUP_CONCAT`, `LOAD_FILE`, `database()`) were all blocked. But I'd noticed something earlier while just poking around the site normally: a completely separate, unrelated endpoint on the "my account" page returns the logged-in user's own row as JSON, and it ignores any `id` parameter you pass it (no IDOR there, but also nothing stopping you from reading your own row with whatever's inside it).

So the plan became: use the SQL injection to overwrite a value in *my own* row with whatever I wanted to extract, then just log in normally and read it back through the legitimate account endpoint.

**Step 1: write the target value into my own row via the injection:**

```
password=x'),('d2@x.com','150','237407','s','p'); UPDATE arc_cli_master SET nome=(SELECT COUNT(*) FROM arc_cli_master) WHERE e_mail='<my test account>'; -- -
```

**Step 2: log in as that test account and read it back normally:**

```
controller=Utente&operation=retrieve_informazioni_atleta
```

```json
{
  "nome": "29183",
  "cognome": "Test",
  "e_mail": "<my test account>"
}
```

`nome` now held whatever I'd pointed the subquery at, in this case, the row count of the entire athlete table. The only real constraint was that the account doing the reading had to be a normal, active athlete account (those activate instantly; the captain accounts I was creating through the injection take 24 hours to activate, so they weren't useful as the reading account).

## Impact

With that read primitive working, I confirmed:

- The athlete table held roughly **29,000 records**.
- The team captain table held roughly **1,270 records**, all sharing the same hardcoded privilege level.
- Passwords in both tables are stored in **plaintext**, not hashed. I confirmed this by extracting a real registered athlete's password value this way, it came back as a readable plaintext string, not a hash. Same for a team captain's stored password.

I stopped there rather than iterating further. The point had already been made: an unauthenticated attacker could extract any column, for any row, for the entire user base, including live plaintext credentials, through a field that just happened to be missing the same escaping every other field in the same query already had.

One more thing worth noting: the endpoint returning the constructed SQL query in its response made this whole process considerably easier to build and debug. Without it, I'd still have found the injection, but it would have taken a lot more blind probing to get there.

I reported this immediately.

## Timeline

Reported the same day I confirmed the database-wide read. The fix is straightforward: escape the `password` field the same way every other field already is, stop returning the raw query in API responses, and stop storing passwords in plaintext in the first place.
