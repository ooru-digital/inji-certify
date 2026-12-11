package io.mosip.certify.core.dto;

import io.mosip.certify.core.constants.VCIErrorConstants;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotEmpty;
import lombok.Data;
import java.util.List;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import jakarta.validation.constraints.NotBlank;

import java.util.Map;

/**
 * OpenID4VCI 1.0 credential request. Unknown parameters must be ignored by the issuer (section 8.2), so
 * they are tolerated here even though the application ObjectMapper rejects unknown fields elsewhere.
 */
@Data
@JsonIgnoreProperties(ignoreUnknown = true)
public class CredentialRequest {

    /**
     * One of credential_configuration_id and credential_identifier is REQUIRED (OID4VCI 1.0 section 8.2).
     * Which one is present, and whether it is known, decides the error code, so the controller checks this
     * rather than bean validation, which could only report a generic invalid_credential_request.
     */
    @JsonProperty("credential_configuration_id")
    private String credentialConfigId;

    @JsonProperty("credential_identifier")
    private String credentialIdentifier;

    @JsonProperty("issuerId")
    private String issuerId;

    /**
     * REQUIRED (in this implementation).
     * JSON object containing proof(s) of possession of the key material the issued Credential shall be bound to.
     * Keys are proof types (e.g., "jwt"); values are non-empty lists of proof strings.
     */
    @Valid
    @NotEmpty(message = VCIErrorConstants.INVALID_PROOF)
    private Map<
            ProofType,
            @NotEmpty(message = VCIErrorConstants.INVALID_PROOF) List<
                    @NotBlank(message = VCIErrorConstants.INVALID_PROOF) String
                    >
            > proofs;
}