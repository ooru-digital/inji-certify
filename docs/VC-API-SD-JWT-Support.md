# VC API SD-JWT Support

Notes for native `dc+sd-jwt` issuance on the W3C VC API path in Inji Certify.

**Related:** [W3C-VC-API-Support.md](./W3C-VC-API-Support.md) (shared request contract), [technical_docs/SD_JWT_Support.md](./technical_docs/SD_JWT_Support.md) (shared SD-JWT config / OID4VCI).

---

## 1. Purpose

| Item | Description |
|------|-------------|
| **API** | `POST /v1/certify/vc-api/credentials/issue` |
| **Format** | `dc+sd-jwt` |
| **Auth** | API key (`X-API-Key`) |
| **Signing** | Same KeyManager path as OID4VCI SD-JWT (`SDJWT.addProof`, `typ: dc+sd-jwt`) |

Format is selected from the onboarded credential configuration’s `credentialFormat`. Clients do not send a separate format field.

---

## 2. Onboarding

Credential config must include:

| Field | Notes |
|-------|-------|
| `credentialFormat` | `dc+sd-jwt` |
| `sdJwtVct` | Required for VC API issuance |
| `signatureAlgo` | e.g. `ES256` (maps via `mosip.certify.signature-algo.key-alias-mapper`) |
| `vcTemplate` | Velocity template for the SD-JWT payload claims |
| `sdClaim` | Optional selective-disclosure JSON paths |

Shared OID4VCI property / metadata guidance: [SD_JWT_Support.md](./technical_docs/SD_JWT_Support.md).

---

## 3. Request / response

### Request (same VCALM shape as LDP / mDoc)

```json
{
  "credential": {
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    "type": ["VerifiableCredential", "MockIdentityCredential"],
    "issuer": "did:web:example.com:issuer",
    "validFrom": "2026-07-24T06:30:00Z",
    "validUntil": "2031-07-24T06:30:00Z",
    "credentialSubject": {
      "id": "did:jwk:...",
      "fullName": "Jane Doe",
      "idNumber": "12345"
    }
  },
  "options": {
    "credentialConfigurationId": "sdjwt-config-id"
  }
}
```

- `credential.credentialSubject` supplies claim values for `vcTemplate` placeholders.
- When `credentialSubject.id` is present, Certify sets SD-JWT `cnf: { "kid": "<id>" }` (caller-trusted; VC API has no wallet proof).
- When `id` is absent, `cnf` is omitted.
- System placeholders `iss`, `vct`, and `cnf` are injected by Certify and are not required from the client.

### Response

```json
{
  "format": "dc+sd-jwt",
  "verifiableCredential": "eyJhbGciOiJFUzI1NiJ9....sig~disclosure~..."
}
```

`verifiableCredential` is the compact SD-JWT **string**.

---

## 4. Processing order

1. Validate non-system `vcTemplate` placeholders against `credentialSubject`
2. Require config `sdJwtVct`
3. Resolve template name + issuer
4. Build template params (`vct`, `iss`, optional `cnf`, validity, claims)
5. Velocity render template
6. **VC API only:** normalize ISO `nbf`/`exp`/`iat` strings → epoch seconds (`VcApiSdJwtClaimsNormalizer`)
7. `SDJWT.createFromTemplatedJson` (selective disclosure)
8. Optional ledger entry
9. `SDJWT.addProof` via KeyManager
10. Return `{ format: "dc+sd-jwt", verifiableCredential: <string> }`

CredIssuer may keep `"nbf": "${validFrom}"` / `"exp": "${validUntil}"` with ISO dates from the VC API request — Certify converts them on this path only.

---

## 5. Errors

| Code | When |
|------|------|
| `missing_mandatory_claim` | `credentialSubject` missing a claim required by `vcTemplate` |
| `dc_sd_jwt_mandatory_fields_missing` | Config missing `sdJwtVct` |
| `unsupported_credential_format` | Format other than `ldp_vc` / `mso_mdoc` / `dc+sd-jwt` |
| `vc_issuance_failed` | SD-JWT create/sign failure |
