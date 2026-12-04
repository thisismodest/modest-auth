# Roadmap

Each step adds as little as it can, and lands with tests for every security property
it brings. Nothing here is a promise of a date.

## The core

- [x] Accounts: email and password
- [x] Passwords: scrypt at OWASP's cost, constant-time checks, hashing a few at a time, sized to the machine
- [x] Sessions: hashed 256-bit tokens, sign out, sign out everywhere
- [x] The session cookie: `__Host-`, `Secure`, `HttpOnly`, `SameSite=Lax`
- [x] Limits per account and address, per account, and per address; IPv6 by /64;
      proxies declared, not guessed
- [x] A working example with Node's own `http` server
- [x] **A request handler** for the Web standard `Request` and `Response`, with the
      `Origin` check built in, and an adapter for Node's `http`
- [x] Changing a password (ending every other session), and deleting an account
- [x] Limits kept in the database: shared between processes, surviving a restart
- [x] Password hashes that record their cost, and are upgraded at sign-in
- [x] Sessions that end after 7 days unused
- [x] New passwords per NIST SP 800-63B, with common passwords refused
- [x] Internal adversarial review: repeated rounds, by AI reviewers each given one area
      (cryptography and sessions, web and HTTP, abuse and supply chain, a lead
      auditor, an exploit developer, a final check), and their findings fixed. Not
      independent.
- [x] A name: modest-auth, on npm, at modest-auth.com

## Next: less for the app to get right

- [x] **Password reset and email confirmation.** Single-use, short-lived, hashed
      tokens, sent by a function the app supplies (now `deliver(message)`: any
      email service, called over HTTPS: no SDK). Email confirmation also lets sign-up
      stop saying which emails have accounts.
- [x] **Changing an email address,** as OWASP advises (0.6.0): approved by the address
      the account has, then confirmed by the new one, ending every session. (Until
      0.6.0, an undo link to the old address after the move instead.)
- [x] **A copy of someone's data on request** (UK GDPR).
- [x] **A record of security events** (sign-ins, failures, pauses, password changes)
      the app can keep, without passwords or tokens in it.
- [x] **Signing in by an emailed link,** always offered beside the password: single-use,
      short-lived, and limited per address, so someone whose sign-in is paused by
      another's guessing can still get in.
- [x] **Seeing and ending single sessions** (ASVS Level 2).
- [x] **Telling people when their password changes,** by email (ASVS Level 2).
- [x] **Checking new passwords against a full breached-password set** (ASVS Level 2),
      through a function the app supplies, so modest-auth itself still makes no network calls.

## Sign-in methods (0.6.0)

- [x] **How people sign in is the site's choice,** and must be made (`signInWith`): any
      of a link, a password, and a passkey, each on its own. A method not chosen is off
      entirely: no routes, and its functions refuse.
- [x] **Getting back in is separate from signing in** (`recovery`): a link to the
      account's email by default, or, on a site that signs in by passkey alone, only a
      link the app's own code makes (`recoveryLink`), so an inbox is never a way in.
- [x] **One stamp per account,** replaced whenever how it's reached changes, so every
      "only if nothing changed meanwhile" check is one rule.
- [x] **Changes need a recent sign-in,** by any method, instead of the password: the
      same rule whatever the site's methods.
- [x] **`allow`:** who may have an account, if not everyone. It can only refuse.
- [x] **Messages as data,** for the app to deliver however it likes (any email service,
      its own words, any language), with `emailFor` for modest-auth's own.

## Codes, and ending access (unreleased)

- [x] **A sign-in link's code** (`"code"` in `signInWith`): 6 digits, in the same
      message, typed instead in the browser that asked (its cookie), for someone reading
      it on another device. The same routes as links; 5 wrong tries, and 10 codes a day
      per address.
- [x] **`endAccess`,** for the app's own code: every session, link, and passkey of an
      account ends, and its password.

## Passkeys (0.6.0)

Sign-in that can't be phished (WebAuthn), as a third method beside links and
passwords, with nothing but `node:crypto`. No attestation (it says what device made a
key, for organisations that only allow certain hardware; synced passkeys mostly can't
give one).

- [x] **The checks,** in their own file (`webauthn.ts`), step by step as the spec
      numbers them: the client data (type, challenge, exactly the handler's origin, not
      framed by another site), the authenticator data (the site's hash, the person
      present and verified, the counter, nothing left over), and the signature over
      exactly the bytes received. A strict CBOR reader for just what passkeys use, and
      keys of three algorithms (EdDSA, ES256, RS256 of 2048 bits or more), each exactly
      its own shape.
- [x] **Passkeys stored** in `auth_passkeys`: public keys only, ids unique across every
      account.
- [x] **Challenges** single-use, five minutes, hashed, kept apart by kind and account.
- [x] **Adding, signing in without an email, listing, and removing,** with notices to
      the account's address, and the stamp changed on every addition and removal.
- [x] **Getting back in by a link is a fresh start:** every session, link, and passkey
      of the account ends.
- [x] **Each change of more than one statement is one transaction,** so another process
      sharing the database sees all of it or none.
- [x] **Tests** with a software authenticator making real keys of each algorithm, each
      check shown to refuse what it should, and the CBOR reader fuzzed.
- [x] **The example's pages** making and using one with `navigator.credentials`.

## Next: what passkeys still want

- [ ] **Post-quantum passkeys (ML-DSA),** as a fourth algorithm beside EdDSA, ES256,
      and RS256: ML-DSA-65 (COSE -49, RFC 9964), its key of type AKP (7) with the public
      key at -1, and an empty context. `node:crypto` already checks it (from a JWK of type
      AKP), so it needs no dependency. Wanted once devices make them: so far 1Password
      does (from 8.12.44), only for sites that list it, and no hardware key ships one.
      Existing passkeys stay as they are; their owners add an ML-DSA one beside them.
- [ ] **Recorded answers from real authenticators** (Apple, Google, Windows, a password
      manager, a security key), kept as test data, and the WebAuthn spec's own test
      vectors.
- [ ] **Each account's own methods,** worked out from what it has: a password (a
      hash), passkeys (its rows), and a link (`link_since`, the date its owner confirmed
      the address for signing in). A sign-in needs the method on the site's list and on
      the account's. A method a site adds later reaches an existing account only once
      its owner, signed in, confirms it (an old address may have changed hands).
      Removing a method is refused if it would leave an account no way in.
- [x] **Passkeys only, for a site** (`signInWith: ["passkey"], recovery: "app"`): no
      link or password sign-in, so there's nothing left to phish. Accounts are still made
      by a link that proves the address; recovery is the app's, by a link its own code
      makes (an admin, support), never from a route.
- [ ] **Passkeys only, for an account that chooses it,** on a site that offers more.

## Edge cases still to solve

- [ ] **An account with no way in yet.** On a passkey-only site, someone opens the
      sign-up link and leaves before adding a passkey: the account exists, with nothing
      to sign in with. With `recovery: "link"` they can ask for another link; with
      `"app"`, only `recoveryLink` gets them back. Perhaps the account isn't made until
      its first passkey is added.
- [ ] **Every passkey lost, with `recovery: "app"`:** a standard way for the app to
      vouch for someone, rather than each app inventing its own.
- [ ] **Links outlive a change to the site's methods** until they run out (60 minutes
      at most).
- [ ] **Notices can be dropped under a flood,** with everything past the 1,000 waiting.
- [ ] `HEAD` to a reading route answers `404`, not the head of its `GET`.

## Before 1.0

- [ ] A paid, independent security audit of a release candidate, and its findings fixed
- [ ] The OpenSSF Best Practices badge (bestpractices.dev), applied for once the audit is
      done: Passing first (met now), then Silver, which also needs an assurance case (the
      threat model is most of it), who decides and who releases, how to repeat a build
      exactly, and who carries the project on if its maintainer can't. Gold needs a
      second, unaffiliated maintainer reviewing changes.
- [ ] A requirement-by-requirement check against OWASP ASVS 5.0 (authentication and
      sessions), in `docs/asvs.md`
- [ ] Two sites using it in production, before the API is called settled
- [ ] Published to npm with provenance; GitHub's private vulnerability reporting on
- [ ] The public API settled: from 1.0, breaking changes only in major versions

## Later, maybe, one at a time

Each only if it can be made as small and certain as the rest, and kept optional
without becoming a plugin system.

- **One sign-in for several sites** on different domains: the smallest useful part of
  OpenID Connect (authorisation code with PKCE, one registered client per site), so
  each site can use any standard library.
- **Two-step sign-in** with an authenticator app (TOTP): the step to ASVS Level 2 and
  NIST AAL2, for sites that keep passwords. Passkeys are the stronger way there.
- **Phone numbers as contacts,** beside email or instead of it. Built only when a site
  needs it; the shape, worked out:
  - **A `contact` setting** (`"email"` by default, so nothing changes for anyone) for
    which kinds a site takes, and a module of contact kinds, each with its own
    cleaning, checks, and limits.
  - **An account has one or more contacts:** an `auth_contacts` table (the account, the
    kind, the address, when it was confirmed), each address unique within its kind. Sign
    up by either; add the other while signed in, confirmed by a message to it, as an
    email move is; never fewer than one.
  - **Notices go to every contact,** so a change made by someone holding the phone is
    told to the email, and the other way round.
  - **A phone receives notices but doesn't sign in until its owner says so:** an account
    is only as strong as its weakest contact, and a number is weaker than an inbox.
  - **`User` becomes `{ id, email?, phone? }`.**
  - **A typed code** (`"code"`, built: each sign-in link's code) for a phone, sent by
    text instead of email.
  - **Its own rows in the threat model first:** a SIM swap gives away a number, so it's
    only as safe as its carrier; a typed code can be phished and guessed, so it needs
    few tries, short lives, and to work only where it was asked for; texts cost money,
    so attackers send them to premium numbers they own, which needs limits by number
    range and country.
- **Push** isn't a contact: it reaches a device, not a person, and proves nothing about
  who's there. It can carry notices already, as `deliver` gets each message as data.
- **Postgres, beside SQLite,** for sites on several machines, and for running
  modest-auth as an auth server of its own, apart from the app. Only if it adds no way
  in: the same queries and transactions, tested against both, with nothing in
  modest-auth's code that behaves differently on one. SQLite stays the default.
- **More sign-ins at once,** for a site with a few thousand people signing in around
  the same time. Checking a session is already cheap; a password sign-in is costly by
  design (about 170 ms and 130MB each; from 0.5.0, as many at once as the machine's
  cores, memory, and thread pool allow). First a benchmark anyone can run, with
  published numbers; then several processes sharing one database, tested and
  documented. Never by lowering the hashing cost.

## Never

- JWT sessions
- A plugin or hook system
- An ORM, or adapters that let any database plug in
- Configuration that makes it less secure
