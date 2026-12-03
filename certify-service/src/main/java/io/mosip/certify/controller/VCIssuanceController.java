package io.mosip.certify.controller;

import io.mosip.certify.core.constants.VCIErrorConstants;
import io.mosip.certify.core.dto.CredentialRequest;
import io.mosip.certify.core.dto.CredentialResponse;
import io.mosip.certify.core.exception.CertifyException;
import io.mosip.certify.core.spi.VCIssuanceService;
import jakarta.validation.Valid;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.MessageSource;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@Slf4j
@RestController
@RequestMapping("/issuance")
public class VCIssuanceController {

    @Autowired
    private VCIssuanceService vcIssuanceService;

    @Autowired
    MessageSource messageSource;

    /**
     * 1. The credential Endpoint MUST accept Access Tokens
     * @param credentialRequest VC credential request
     * @return Credential Response w.r.t requested format
     * @throws CertifyException
     */
    @PostMapping(value = "/credential",produces = "application/json")
    public CredentialResponse getCredential(@Valid @RequestBody CredentialRequest credentialRequest) throws CertifyException {
        log.info("Get credential request received for credential configuration id: {}", credentialRequest.getCredentialConfigId());
        validateCredentialSelector(credentialRequest);
        return vcIssuanceService.getCredential(credentialRequest);
    }

    /**
     * OID4VCI 1.0 section 8.2: a request names its credential by exactly one of credential_identifier and
     * credential_configuration_id. Certify returns no authorization_details from its token endpoint, so it
     * never issues credential identifiers, and any credential_identifier a wallet sends is unknown to it.
     */
    static void validateCredentialSelector(CredentialRequest request) {
        boolean hasConfigId = StringUtils.hasText(request.getCredentialConfigId());
        if (request.getCredentialIdentifier() != null) {
            if (hasConfigId) {
                throw new CertifyException(VCIErrorConstants.INVALID_CREDENTIAL_REQUEST,
                        "credential_identifier and credential_configuration_id must not both be present");
            }
            throw new CertifyException(VCIErrorConstants.UNKNOWN_CREDENTIAL_IDENTIFIER,
                    "credential_identifier was not issued by this authorization server");
        }
        if (!hasConfigId) {
            throw new CertifyException(VCIErrorConstants.INVALID_CREDENTIAL_REQUEST,
                    "credential_configuration_id is required");
        }
    }
}
