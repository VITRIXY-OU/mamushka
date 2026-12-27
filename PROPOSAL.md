# Nested JWKs: publishing post-quantum keys inside classical keys

**Fabiana A. Martinez**, VITRIXY OÜ, Tallinn, Estonia · ORCID 0009-0002-3280-5383\
Version 0.1, December 2026 · Experimental · Text: CC BY 4.0

## Summary

An issuer can add a post-quantum key to its existing JWK Set by placing it inside an entry that looks like a classical key. Existing readers see a key type they know and keep working. New readers open the entry and use the key inside.

In our tests, all 72 library versions we tried kept verifying RS256 tokens with these sets. With the post-quantum key added directly to `keys`, 27 of the 72 stopped working.

This is an experimental proposal, for ID Tokens only. Access tokens are out of scope for now.

## The problem

An issuer publishes its public keys as a JWK Set at its `jwks_uri`. When it adds a key of a type that some readers do not know, those readers reject the whole set, including the keys they could still use. [RFC 7517, section 5](https://www.rfc-editor.org/rfc/rfc7517#section-5) says that implementations SHOULD ignore keys they do not understand, but it does not require it.

## The idea

Each entry works like a nesting doll. Outside, it has the form of a classical key. Inside, it carries the key to use. Our working name for it is *mamushka*.

- **Existing keys** carry a full copy of themselves. This is recommended from day one.
- **Each new key** gets its own entry and its own `kid`. For new keys, nesting is required.
- **A future key type** goes inside an entry of the same form. The shape of the set does not change again.

A new reader always does the same thing: it opens the entry and uses what is inside. In an old entry it finds the old key; in a new entry it finds the new key.

```json
{"keys": [
  {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "rsa-1", "n": "…", "e": "AQAB",
   "current": {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "rsa-1", "n": "…", "e": "AQAB"}},
  {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "Suiu…KXVM", "n": "…", "e": "AQAB",
   "current": {"kty": "AKP", "use": "sig", "alg": "ML-DSA-65", "kid": "Suiu…KXVM", "pub": "…"}}
]}
```

`current` is a provisional member name. [RFC 7517, section 4](https://www.rfc-editor.org/rfc/rfc7517#section-4) requires readers to ignore members of a JWK that they do not understand.

## Rules for the issuer

1. Keep the existing keys and their `kid` values. It is recommended to place a full copy of each one inside itself.
2. Add each new key in its own entry, with a `kid` that was never used. The `kid` is the same outside and inside.
3. Use as `kid` of a new key its [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) thumbprint. This is the seal: if the key changes, the `kid` changes.
4. Put outside each new key a fresh classical key that never signs anything, and discard its private part as soon as it is created. Do not repeat a classical key that is already in the set.
5. Publish the new key before using it, ideally by at least the maximum age of the copies that readers keep.
6. Sign with the new key only for the clients that asked for it.
7. Never replace a key under the same `kid`. The only exception is the outer key of a new entry, which does not sign.
8. Never publish `current` as empty or `null`. Use one level only: the inner key does not carry another key.
9. Never publish private material, outside or inside.
10. Before publishing, check that no `kid` and no outer key is repeated.

## Rules for the reader

**Existing readers** do nothing. They read the outer key and ignore the member they do not know.

**New readers:**

1. Look for the key by `kid` and open only that entry. Do not interpret the others.
2. If there is a key inside, use it. If it is damaged or nested again, reject the token; never fall back to the outer key. If there is nothing inside, it is an existing key: use it only if its algorithm is one the reader accepts.
3. Check the seal: the `kid` must be the thumbprint of the inner key. The only exception is an existing key that carries itself, which keeps its historic `kid`.
4. Accept only the algorithm the client asked for, except during the switch.
5. Keep a copy of the set with a maximum age and check that age on every use, so that the copy is also renewed after an idle period. If the copy has expired and cannot be renewed, reject.
6. Download again when the `kid` is missing or the algorithm does not match, with a minimum wait between such downloads. If the answer is not a JWK Set, keep the previous copy while it is still valid.
7. Fetch the set only over HTTPS, including redirects, with a time limit and a size limit.

## The switch, client by client

Each client decides when to move. The others do not change anything.

1. The issuer adds the entry with the new key.
2. The client updates all its programs that share the same client registration.
3. The client verifies a trial token signed with the new key. This shows the failures of the switch before anyone depends on it.
4. The client asks the issuer to sign with the new algorithm. For ID Tokens, the registration parameter [`id_token_signed_response_alg`](https://openid.net/specs/openid-connect-registration-1_0.html) already exists.
5. For an agreed period, at least the lifetime of the longest token already issued, the client accepts both signatures. The old one is valid only with existing keys, never with the outer key of a new entry.
6. When the period ends, the client accepts only the new algorithm.

**Replacing one new key with another.** The issuer adds another entry with a new `kid`, starts signing with it, and removes the previous entry when the tokens it signed have expired. If the key was stolen, it removes the entry at once.

**Withdrawing a classical key.** An existing key is removed and replaced as today. The outer key of a new entry can be replaced on its own: the `kid` and the inner key stay, and the tokens already issued remain valid.

## What we tested

We ran 72 versions of 35 library projects in 11 languages, verifying real RS256 signatures.

| How the new key is published | Existing versions that stop working |
| --- | --- |
| Directly in `keys` | 27 of 72 |
| In a separate section of the same document | 2 of 72 |
| Inside a classical key (this proposal) | 0 of 72 |

The last row holds with and without copies in the existing keys, and with the new entry first or last. The existing versions reject tokens signed with the new key, as expected; that is why the issuer signs with it only for the clients that asked.

Badly built sets can still cause failures. A `null` in `current` broke 2 versions, and a repeated classical key placed first broke 2 others. Rules 4 and 8 for the issuer come from those cases.

### What the copy in the existing keys brings

We wrote down 30 possible failures of readers and issuers before running the test, and then checked when each one appears.

| When the failure appears | With a full copy | With nothing |
| --- | --- | --- |
| Before the first new key exists | 14 | 1 |
| The day the new key is published, when nobody uses it | 4 | 6 |
| The day a client switches | 8 | 15 |
| Not seen in the test | 4 | 8 |

The copy moved 10 failures to an earlier moment, when no client depends on the new key. It also makes 2 errors possible that do not exist without it. The gain needs readers that always open the entry: if they open it only after the client asks for the new key, 3 failures move and not 10.

The 30 failures are our own choice, so 10 of 30 is not a probability. We also measured lighter forms; the results are in `results/ready-copy.csv`.

### Size

| JWK Set | Bytes |
| --- | --- |
| Three classical keys | 1,252 |
| The same, each with its copy | 2,524 |
| Each new ML-DSA-65 entry adds about | 3,170 |

One widely used library has a default download limit of 51,200 bytes. It accepted three classical keys with 15 new entries and rejected the set with 16.

## Security considerations

- **Opening the entry is not enough.** While a client also accepts the old algorithm, a token forged with an old key is accepted. The security gain comes when the client stops accepting it, so the switch period should be short and have an end date.
- **Clients that do not switch keep today's protection.** The proposal keeps them working; it does not protect them from a quantum attack.
- **The outer key of a new entry must never sign.** If its private part were kept and stolen, existing readers would accept tokens forged with it. New readers would not.
- **A stolen key may be accepted until the copy is renewed.** The maximum age of the copy is the bound for that risk.
- **The seal does not protect a compromised set.** Whoever controls the set can publish another key with its own thumbprint. The seal detects an issuer that changes a key and forgets to change the `kid`.
- **Parse key by key.** A reader that interprets the whole set at once may reject it because of an unknown type inside another entry.

## Not tested

- An existing library acting as the new reader. The only new reader is our example.
- Complete identity servers. We tested libraries on their own.
- C, C++ and the latest versions of the Swift library.
- An independent security review.

## Related work

We did not find an equal proposal. Our search did not cover every mailing list message, every code repository or patents in depth.

| Proposal | What it does | Difference |
| --- | --- | --- |
| [De Medeiros](https://datatracker.ietf.org/doc/draft-demedeiros-oidc-crypto-agility/) | The client asks for keys by algorithm | A smaller set; the server answers each request differently |
| [Hardt, OSKAN](https://dickhardt.github.io/oskan/main.html) | Publishes the new keys at another address | Separates old and new completely; two addresses to maintain |
| [Campbell](https://datatracker.ietf.org/doc/html/draft-campbell-accept-jwks) | The reader signals that it can skip unknown keys | The set keeps its form; each request carries the signal |
| [Sharma](https://datatracker.ietf.org/doc/html/draft-laxsharma-jose-jwk-set-processing-00) | Requires readers to skip keys they cannot use | Sets the rule for future readers; existing ones work once updated |
| [Madden](https://www.mail-archive.com/jose@ietf.org/msg07398.html) | Suggests a `better_keys` field next to `keys` | A separate section rather than a nested key |
| [QAuth](https://github.com/qauth-labs/qauth) | Each old key states which new signatures to require | The closest one; the new key does not travel inside |

Two points from the mailing list discussion also apply here. The existing program receives no signal that it is out of date; the issuer knows which clients have not asked for the new key and can tell them. And the new member is permanent by design, so that the set does not have to be redesigned for the next algorithm.

## IANA considerations

If the idea moves forward, the final member name would need registration in the [JSON Web Key Parameters registry](https://www.iana.org/assignments/jose/jose.xhtml).

## Open questions

1. What should the final member name be?
2. How does a resource server ask for the new key for access tokens?
3. What maximum age should be recommended for the saved copy?
4. When can the issuer remove an outer key that nobody uses?
5. How does the issuer confirm the switch? The client information response of [RFC 7592](https://www.rfc-editor.org/rfc/rfc7592) is one option.

## Code and data

The example in Go, its tests and the results per library version are published with this text. The code is an example, not a production library: it verifies the signature only.

The code, tests and text were prepared with AI assistance, under the author's direction.
