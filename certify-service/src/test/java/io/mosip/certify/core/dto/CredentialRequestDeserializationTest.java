package io.mosip.certify.core.dto;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

class CredentialRequestDeserializationTest {

    // Same construction as AppConfig#objectMapper: a bare JsonMapper, which fails on unknown properties by default.
    private final ObjectMapper objectMapper = JsonMapper.builder().build();

    @Test
    void unknownParametersAreIgnored() throws Exception {
        // OpenID4VCI 1.0 section 8.2: the issuer must ignore parameters it does not understand.
        // The OIDF conformance suite sends a random one to check exactly this.
        String body = "{\"credential_configuration_id\":\"mdl-mdoc-bdr\","
                + "\"proofs\":{\"jwt\":[\"a.b.c\"]},"
                + "\"42rFCqdPGf7Sa4mr\":\"byHDh0p80SkMUYWu\"}";

        CredentialRequest request = objectMapper.readValue(body, CredentialRequest.class);

        assertEquals("mdl-mdoc-bdr", request.getCredentialConfigId());
        assertEquals(List.of("a.b.c"), request.getProofs().get(ProofType.JWT));
    }
}
