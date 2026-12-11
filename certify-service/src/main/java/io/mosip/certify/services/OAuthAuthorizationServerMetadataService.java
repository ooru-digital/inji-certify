package io.mosip.certify.services;

import io.mosip.certify.core.dto.OAuthAuthorizationServerMetadataDTO;
import io.mosip.certify.dpop.DpopProofValidator;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.Arrays;
import java.util.List;

/**
 * Service for handling OAuth 2.0 Authorization Server Metadata
 */
@Slf4j
@Service
public class OAuthAuthorizationServerMetadataService {

    private static final String AUTHORIZATION_CODE = "authorization_code";
    private static final String CODE = "code";

    @Value("${mosip.certify.oauth.issuer:}")
    private String issuer;

    /** Source of the DPoP algorithms advertised, so the metadata cannot drift from what is enforced. */
    @Autowired(required = false)
    private DpopProofValidator dpopProofValidator;

    /**
     * Optional. RFC 8414 section 2 requires an authorization_endpoint whenever authorization_code is
     * advertised; a deployment that fronts Certify with one, or that must publish one, sets it here.
     */
    @Value("${mosip.certify.oauth.authorization-endpoint:}")
    private String authorizationEndpoint;

    @Value("${mosip.certify.oauth.token-endpoint:}")
    private String tokenEndpoint;

    @Value("${mosip.certify.oauth.jwks-uri:}")
    private String jwksUri;

    @Value("${mosip.certify.oauth.grant-types-supported:authorization_code}")
    private String grantTypesSupported;

    @Value("${mosip.certify.oauth.response-types-supported:code}")
    private String responseTypesSupported;

    @Value("${mosip.certify.oauth.code-challenge-methods-supported:S256}")
    private String codeChallengeMethodsSupported;

    @Value("${mosip.certify.oauth.interactive-authorization-endpoint:}")
    private String interactiveAuthorizationEndpoint;

    @Value("${mosip.certify.oauth.require-interactive-authorization-request:true}")
    private boolean requireInteractiveAuthorizationRequest;

    /**
     * Builds and returns OAuth 2.0 Authorization Server Metadata
     * @return OAuthAuthorizationServerMetadataDTO containing the OAuth Authorization Server metadata
     */
    public OAuthAuthorizationServerMetadataDTO getOAuthAuthorizationServerMetadata() {
        log.debug("Building OAuth Authorization Server metadata");

        OAuthAuthorizationServerMetadataDTO metadata = new OAuthAuthorizationServerMetadataDTO();
        
        metadata.setIssuer(issuer);
        metadata.setTokenEndpoint(tokenEndpoint);
        metadata.setJwksUri(jwksUri);

        List<String> grantTypes = parseCommaSeparatedValues(grantTypesSupported);
        List<String> responseTypes = parseCommaSeparatedValues(responseTypesSupported);
        boolean hasAuthorizationEndpoint = StringUtils.hasText(authorizationEndpoint);
        if (!hasAuthorizationEndpoint && !StringUtils.hasText(interactiveAuthorizationEndpoint)) {
            // With nowhere to start an authorization, advertising the code grant would promise a flow
            // that cannot run, and RFC 8414 section 2 would then require an authorization_endpoint.
            grantTypes = grantTypes.stream().filter(g -> !AUTHORIZATION_CODE.equals(g.trim())).toList();
            responseTypes = responseTypes.stream().filter(r -> !CODE.equals(r.trim())).toList();
        }
        if (hasAuthorizationEndpoint) {
            metadata.setAuthorizationEndpoint(authorizationEndpoint.trim());
        }
        metadata.setGrantTypesSupported(grantTypes);
        metadata.setResponseTypesSupported(responseTypes);
        metadata.setCodeChallengeMethodsSupported(parseCommaSeparatedValues(codeChallengeMethodsSupported));
        metadata.setInteractiveAuthorizationEndpoint(interactiveAuthorizationEndpoint);
        metadata.setRequireInteractiveAuthorizationRequest(requireInteractiveAuthorizationRequest);
        if (dpopProofValidator != null && !dpopProofValidator.getAllowedAlgorithms().isEmpty()) {
            metadata.setDpopSigningAlgValuesSupported(dpopProofValidator.getAllowedAlgorithms());
        }

        log.debug("OAuth Authorization Server metadata built successfully for issuer: {}", issuer);
        return metadata;
    }

    /**
     * Helper method to parse comma-separated values into a list
     * @param commaSeparatedValues the comma-separated string
     * @return List of string values
     */
    private List<String> parseCommaSeparatedValues(String commaSeparatedValues) {
        if (commaSeparatedValues == null || commaSeparatedValues.trim().isEmpty()) {
            return Arrays.asList();
        }
        return Arrays.asList(commaSeparatedValues.split(","));
    }
}
