package io.mosip.certify.core.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

/**
 * OAuth 2.0 Authorization Server Metadata DTO as per RFC 8414
 * authorization_endpoint is published only when a deployment configures one; Certify's own
 * authorization code flow runs through interactive_authorization_endpoint.
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@JsonInclude(JsonInclude.Include.NON_EMPTY)
public class OAuthAuthorizationServerMetadataDTO {

    /**
     * The authorization server's issuer identifier
     */
    @JsonProperty("issuer")
    private String issuer;

    /**
     * URL of the authorization endpoint. RFC 8414 section 2 requires it whenever a grant type that
     * uses it (authorization_code) is advertised. Omitted when not configured.
     */
    @JsonProperty("authorization_endpoint")
    private String authorizationEndpoint;

    /** RFC 9449 §5.1: the JWS algorithms the token endpoint accepts on a DPoP proof. */
    @JsonProperty("dpop_signing_alg_values_supported")
    private List<String> dpopSigningAlgValuesSupported;

    /**
     * URL of the authorization server's token endpoint
     */
    @JsonProperty("token_endpoint")
    private String tokenEndpoint;

    @JsonProperty("jwks_uri")
    private String jwksUri;

    /**
     * JSON array containing a list of the OAuth 2.0 grant type values that this authorization server supports
     */
    @JsonProperty("grant_types_supported")
    private List<String> grantTypesSupported;

    /**
     * JSON array containing a list of the OAuth 2.0 response type values that this authorization server supports
     */
    @JsonProperty("response_types_supported")
    private List<String> responseTypesSupported;

    /**
     * JSON array containing a list of PKCE code challenge methods supported by this authorization server
     */
    @JsonProperty("code_challenge_methods_supported")
    private List<String> codeChallengeMethodsSupported;

    /**
     * Interactive authorization endpoint for OAuth 2.0 flows
     */
    @JsonProperty("interactive_authorization_endpoint")
    private String interactiveAuthorizationEndpoint;

    /**
     * Indicates that Authorization Request for credential issuance must use
     * the Interactive Authorization Endpoint.
     */
    @JsonProperty("require_interactive_authorization_request")
    private Boolean requireInteractiveAuthorizationRequest;
}
