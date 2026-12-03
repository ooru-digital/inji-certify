/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
package io.mosip.certify.utils;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.mosip.certify.core.constants.Constants;
import io.mosip.certify.core.constants.ErrorConstants;
import io.mosip.certify.core.exception.CertifyException;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.Iterator;
import java.util.Map;
import java.util.Set;

/**
 * VC API–only helper: CredIssuer templates often bind JWT {@code nbf}/{@code exp}/{@code iat}
 * to Certify's ISO-8601 {@code validFrom}/{@code validUntil}. Nimbus requires NumericDate
 * (epoch seconds). Normalize after Velocity, before SD-JWT assembly.
 */
public final class VcApiSdJwtClaimsNormalizer {

    private static final Set<String> NUMERIC_DATE_CLAIMS = Set.of("nbf", "exp", "iat");
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private VcApiSdJwtClaimsNormalizer() {
    }

    /**
     * Replaces top-level ISO-8601 string values for {@code nbf}/{@code exp}/{@code iat}
     * with epoch seconds. Leaves numeric values and other claims unchanged.
     */
    public static String normalizeIsoNumericDateClaims(String templatedJson) {
        try {
            JsonNode root = MAPPER.readTree(templatedJson);
            if (!(root instanceof ObjectNode objectNode)) {
                return templatedJson;
            }
            boolean changed = false;
            Iterator<Map.Entry<String, JsonNode>> fields = objectNode.fields();
            while (fields.hasNext()) {
                Map.Entry<String, JsonNode> entry = fields.next();
                if (!NUMERIC_DATE_CLAIMS.contains(entry.getKey())) {
                    continue;
                }
                JsonNode value = entry.getValue();
                if (value != null && value.isTextual()) {
                    objectNode.put(entry.getKey(), parseInstant(value.asText(), entry.getKey()).getEpochSecond());
                    changed = true;
                }
            }
            return changed ? MAPPER.writeValueAsString(objectNode) : templatedJson;
        } catch (CertifyException e) {
            throw e;
        } catch (Exception e) {
            throw new CertifyException(ErrorConstants.JSON_PROCESSING_ERROR,
                    "Failed to normalize SD-JWT numeric date claims for VC API");
        }
    }

    private static Instant parseInstant(String value, String claim) {
        try {
            return Instant.parse(value);
        } catch (DateTimeParseException e) {
            try {
                return ZonedDateTime.parse(value,
                                DateTimeFormatter.ofPattern(Constants.UTC_DATETIME_PATTERN).withZone(ZoneOffset.UTC))
                        .toInstant();
            } catch (DateTimeParseException ex) {
                throw new CertifyException(ErrorConstants.SD_CLAIMS_PARSE_ERROR,
                        "SD-JWT claim '" + claim + "' must be a NumericDate or ISO-8601 datetime; got: " + value);
            }
        }
    }
}
