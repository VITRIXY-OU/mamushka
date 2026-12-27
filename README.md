# Nested JWKs (mamushka)

Publish a post-quantum key inside an entry that looks like a classical key, so that existing JWK Set readers keep working.

- **The proposal:** [PROPOSAL.md](PROPOSAL.md) (English, reference text) · [PROPUESTA.es.md](PROPUESTA.es.md) (Spanish)
- **The example:** a small issuer and reader in Go, with tests
- **The results:** [results/](results/), per library version

Status: experimental, for ID Tokens only. The member name `current` is provisional. This is an example to try the idea, not a production library.

## If you sign tokens

1. **On day one**, build your set with `List(existingKeys, nil)`. Each existing key carries a full copy of itself, and existing readers notice nothing. `List` rejects repeated kids and repeated outer keys.
2. **When you want to offer a post-quantum key**, create it and build its entry with `NewEntry`. Store that entry and add it to `List`. Publish it before using it, by at least as long as your clients keep their copy.
3. **When a client asks for it**, send a trial token signed with the new key first. If it is accepted, sign that client's tokens with the new key and set the header `kid` to the one `NewEntry` gave you. Everyone else keeps getting the same signatures as before.
4. **To replace a new key**, repeat step 2 and remove the previous entry when the tokens it signed have expired. If it was stolen, remove it at once.

## If you verify tokens

```go
reader := &mamushka.Reader{
    Fetch:      mamushka.HTTPFetch(http.DefaultClient, "https://issuer.example/jwks", 200_000, 5*time.Second),
    Accept:     []string{"RS256"}, // before the switch
    Open:       true,              // always open the entry and use what is inside
    Sealed:     true,              // the kid of a new key must be its thumbprint
    MaxAge:     5 * time.Minute,
    MinRefetch: 30 * time.Second,
}
err := reader.Verify(token)
```

1. Create one `Reader` per issuer and share it.
2. Before the switch, verify a trial token with a separate `Reader` whose `Accept` is `[]string{"ML-DSA-65"}`.
3. For the switch, set `Accept` to `[]string{"ML-DSA-65"}`, `Old` to `[]string{"RS256"}` and `OldUntil` to the end date. After that date, only the new signature is accepted.
4. `Verify` **checks the signature only**. Your code must still check the issuer, the audience, the expiry and the other claims.

The times are examples. [example_test.go](example_test.go) shows the whole path.

## Run the tests

Go 1.27 or later, no external dependencies:

```
go test -v ./...
```

The keys are created on each run and are not stored.

## Licences

Code: Apache 2.0 ([LICENSE](LICENSE)). Texts and results: CC BY 4.0 ([LICENSE-CC-BY-4.0.txt](LICENSE-CC-BY-4.0.txt)).

Fabiana A. Martinez, VITRIXY OÜ, Tallinn, Estonia · critical@vitrixy.eu
