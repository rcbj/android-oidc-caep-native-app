# Outbound interop vectors (JWE)

`jwe/` holds JWEs encrypted to TEST client keys by iya-sts's own encryption code, as interop test data:
every algorithm iya-sts can encrypt an ID Token, UserInfo response, JARM or introspection response with
(RSA-OAEP-256, ECDH-ES and its key-wrap forms, ML-KEM-512/768/1024 direct and +AxxxKW, HPKE-0 to HPKE-16
Integrated and Key Encryption), each with its recipient private key, the expected plaintext, and a
`--wrong-key` twin that must fail. The keys were generated for this purpose and appear nowhere else.

They are data only (no iya-sts code). Regenerate them with `sig-interop-vectors/outbound/run.sh`; the
format is `sig-interop-vectors/OUTBOUND_SPEC.md` section 11. `JWEVectorTests` runs every one.
