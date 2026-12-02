package io.mosip.certify.core.constants;

// Error constants specific to the OpenId4VCI Credential Error Response implementation
// Ref : https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0-ID1.html#name-credential-error-response
public class VCIErrorConstants {
    public static final String INVALID_REQUEST = "invalid_request";
    public static final String INVALID_SCOPE = "invalid_scope";
    public static final String INVALID_CREDENTIAL_REQUEST = "invalid_credential_request";
    public static final String UNSUPPORTED_CREDENTIAL_TYPE = "unsupported_credential_type";
    public static final String UNSUPPORTED_CREDENTIAL_FORMAT = "unsupported_credential_format";
    public static final String INVALID_PROOF = "invalid_proof";
    // OID4VCI 1.0 §8.3.1.2: the requested Credential Configuration is unknown to this issuer.
    public static final String UNKNOWN_CREDENTIAL_CONFIGURATION = "unknown_credential_configuration";
    // OID4VCI 1.0 §8.3.1.2: the requested credential_identifier was not issued by this Authorization Server.
    public static final String UNKNOWN_CREDENTIAL_IDENTIFIER = "unknown_credential_identifier";
}
