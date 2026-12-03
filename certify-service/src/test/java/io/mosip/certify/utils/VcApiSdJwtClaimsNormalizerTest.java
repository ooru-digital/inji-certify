/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
package io.mosip.certify.utils;

import io.mosip.certify.core.constants.ErrorConstants;
import io.mosip.certify.core.exception.CertifyException;
import org.junit.Test;

import java.time.Instant;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

public class VcApiSdJwtClaimsNormalizerTest {

    @Test
    public void normalizeIsoNumericDateClaims_convertsIsoStringsToEpochSeconds() {
        String input = "{"
                + "\"nbf\": \"2026-07-24T06:30:00.000Z\","
                + "\"exp\": \"2031-07-24T06:30:00Z\","
                + "\"fullName\": \"Jane Doe\""
                + "}";

        String normalized = VcApiSdJwtClaimsNormalizer.normalizeIsoNumericDateClaims(input);

        assertTrue(normalized.contains("\"nbf\":" + Instant.parse("2026-07-24T06:30:00.000Z").getEpochSecond()));
        assertTrue(normalized.contains("\"exp\":" + Instant.parse("2031-07-24T06:30:00Z").getEpochSecond()));
        assertTrue(normalized.contains("\"fullName\":\"Jane Doe\""));
    }

    @Test
    public void normalizeIsoNumericDateClaims_leavesNumericDatesUnchanged() {
        String input = "{\"nbf\":1784874600,\"exp\":1942674600,\"fullName\":\"Jane Doe\"}";

        assertEquals(input, VcApiSdJwtClaimsNormalizer.normalizeIsoNumericDateClaims(input));
    }

    @Test
    public void normalizeIsoNumericDateClaims_throws_whenDateUnparseable() {
        String input = "{\"nbf\": \"not-a-date\", \"fullName\": \"Jane Doe\"}";

        CertifyException ex = assertThrows(CertifyException.class,
                () -> VcApiSdJwtClaimsNormalizer.normalizeIsoNumericDateClaims(input));
        assertEquals(ErrorConstants.SD_CLAIMS_PARSE_ERROR, ex.getErrorCode());
    }
}
