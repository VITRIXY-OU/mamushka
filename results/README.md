# Results

Run locally on 26 and 27 December 2026, on Ubuntu 24.04 (Swift on Ubuntu 26.04). All keys were created for the tests. No private key is included.

## existing-readers.csv

72 versions of 35 library projects in 11 languages. Each one reads a JWK Set and verifies an RS256 token signed by a classical key of that set. `ok` means that the signature was verified; `fails` means an error or a rejection. As controls, every version accepts the plain classical set and rejects a set without the signing key.

| Column | The set |
| --- | --- |
| `direct_…` | The ML-DSA-65 key is one more key in `keys`, first or last |
| `separate_section_…` | The new keys are in another top-level member, after or before `keys` |
| `nested_day_one` | Three classical keys, each with its copy inside; no new key yet |
| `nested_new_entry_…` | The same, plus one new entry, last or first |
| `nested_existing_keys_untouched` | Three classical keys without copies, plus one new entry |

The sample is our own choice, and several libraries share code, so the counts do not represent the whole ecosystem. Versions that already failed with the plain classical set in our environment were left out.

Other checks, not in the table:

- `current: null` fails in github.com/lestrrat-go/jwx/v3 v3.0.0 and v3.5.2. Other damaged inner keys did not affect any version.
- Repeating a classical key outside a new one, placed first, fails in jjwt 0.12.3 and 0.13.0.
- The remote reader of nimbus-jose-jwt 10.11.1, with its default limit of 51,200 bytes, accepts three classical keys with 15 new entries (50,074 bytes) and rejects 16 (53,244 bytes).

## ready-copy.csv

When each of 30 failures appears, for six ways of preparing the existing keys: a full copy (the proposal), nothing, a short mark that says "same key", a light form that omits the large value, a value combined with the outer key, and a thumbprint. The list of failures was written before the first run. The last three forms were added after the first results were known.

## Test programs

`existing-readers-test/` and `ready-copy-test/` hold the programs as they were run. Their file names, comments and output are in Spanish. The main terms:

| Spanish | English |
| --- | --- |
| `a_control` | control: classical keys only |
| `b1_mezcla_primera`, `b2_mezcla_ultima` | new key first, last |
| `c1_aparte_despues`, `c2_aparte_antes` | separate section after, before (in `sets/nested`: existing keys untouched, day one) |
| `z_sin_clave` | the signing key is missing |
| `FALLA` | fails |
| `falla`, `lista`, `clave`, `lector`, `huella` | failure, set, key, reader, thumbprint |
| `antes`, `publicación`, `pase`, `no aparece` | before the first new key, publication day, switch day, not seen |

The files in `ready-copy-test/` end in `.txt` so that they stay out of the Go module. Remove that ending in an empty folder with its own `go.mod` to run them.
