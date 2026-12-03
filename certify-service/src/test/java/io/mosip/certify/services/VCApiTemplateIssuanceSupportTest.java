/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */
package io.mosip.certify.services;

import foundation.identity.jsonld.JsonLDObject;
import io.mosip.certify.api.dto.VCResult;
import io.mosip.certify.config.VelocityEnvConfig;
import io.mosip.certify.core.constants.ErrorConstants;
import io.mosip.certify.core.constants.VCFormats;
import io.mosip.certify.core.constants.VCDM2Constants;
import io.mosip.certify.core.constants.VCIErrorConstants;
import io.mosip.certify.core.dto.CredentialConfigurationDTO;
import io.mosip.certify.core.exception.CertifyException;
import io.mosip.certify.core.spi.CredentialLedgerService;
import io.mosip.certify.core.constants.Constants;
import io.mosip.certify.credential.CredentialFactory;
import io.mosip.certify.credential.SDJWT;
import io.mosip.certify.credential.W3CJsonLD;
import io.mosip.certify.entity.Issuer;
import io.mosip.certify.mdoc.MdocVcApiIssuanceSupport;
import io.mosip.certify.utils.CredentialCacheKeyGenerator;
import io.mosip.certify.utils.LedgerUtils;
import io.mosip.certify.utils.VcApiValidityResolver;
import io.mosip.certify.vcformatters.VCFormatter;
import org.json.JSONObject;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.MockitoJUnitRunner;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@RunWith(MockitoJUnitRunner.class)
public class VCApiTemplateIssuanceSupportTest {

    private static final String TEMPLATE_NAME = "FarmerCredential|https://www.w3.org/2018/credentials/v1";
    private static final String DID_URL = "did:web:test.issuer";
    private static final VcApiValidityResolver.ValidityWindow DEFAULT_VALIDITY =
            new VcApiValidityResolver.ValidityWindow("2026-01-01T00:00:00.000Z", "2028-01-01T00:00:00.000Z");

    @InjectMocks
    private VCApiTemplateIssuanceSupport support;

    @Mock
    private CredentialCacheKeyGenerator credentialCacheKeyGenerator;
    @Mock
    private VCFormatter vcFormatter;
    @Mock
    private CredentialFactory credentialFactory;
    @Mock
    private StatusListCredentialService statusListCredentialService;
    @Mock
    private CredentialLedgerService credentialLedgerService;
    @Mock
    private LedgerUtils ledgerUtils;
    @Mock
    private VelocityEnvConfig velocityEnvConfig;
    @Mock
    private IssuerResolver issuerResolver;
    @Mock
    private MdocVcApiIssuanceSupport mdocVcApiIssuanceSupport;

    private Issuer issuer;

    @Before
    public void setUp() {
        ReflectionTestUtils.setField(support, "didUrl", DID_URL);
        ReflectionTestUtils.setField(support, "renderTemplateId", "");
        ReflectionTestUtils.setField(support, "idPrefix", "");
        ReflectionTestUtils.setField(support, "isLedgerEnabled", false);
        when(velocityEnvConfig.getEnvConfigs()).thenReturn(new HashMap<>());
        issuer = new Issuer();
        issuer.setIssuerId("farmer");
        issuer.setDidUrl(DID_URL);
        issuer.setIdentifier("https://test.issuer");
        when(issuerResolver.resolve(any())).thenReturn(issuer);
    }

    @Test
    public void resolveTemplateName_returnsTemplateName_whenMappingExists() {
        when(credentialCacheKeyGenerator.generateKeyFromCredentialConfigKeyId("farmer-credential"))
                .thenReturn(TEMPLATE_NAME);

        assertEquals(TEMPLATE_NAME, support.resolveTemplateName("farmer-credential"));
    }

    @Test
    public void resolveTemplateName_throwsCertifyException_whenTemplateNotFound() {
        when(credentialCacheKeyGenerator.generateKeyFromCredentialConfigKeyId("missing-config"))
                .thenReturn("default-key");

        CertifyException ex = assertThrows(CertifyException.class,
                () -> support.resolveTemplateName("missing-config"));
        assertEquals(ErrorConstants.CONFIG_NOT_FOUND_BY_ID, ex.getErrorCode());
    }

    @Test
    public void issueFromTemplate_throwsCertifyException_whenUnsupportedFormat() {
        CredentialConfigurationDTO config = ldpConfig();
        config.setCredentialFormat("unknown_format");

        CertifyException ex = assertThrows(CertifyException.class,
                () -> support.issueFromTemplate(Map.of("fullName", "Jane Doe"), config, DEFAULT_VALIDITY));
        assertEquals(VCIErrorConstants.UNSUPPORTED_CREDENTIAL_FORMAT, ex.getErrorCode());
    }

    @Test
    public void issueFromTemplate_success_withDcSdJwtFormat() {
        CredentialConfigurationDTO config = sdJwtConfig();
        Map<String, Object> credentialSubject = Map.of("fullName", "Jane Doe", "id", "did:jwk:eyJ...");
        when(credentialCacheKeyGenerator.generateKeyFromCredentialConfigKeyId(config.getCredentialConfigKeyId()))
                .thenReturn(TEMPLATE_NAME);

        SDJWT mockSdJwt = mock(SDJWT.class);
        when(credentialFactory.getCredential(VCFormats.DC_SD_JWT)).thenReturn(Optional.of(mockSdJwt));
        ArgumentCaptor<Map<String, Object>> paramsCaptor = ArgumentCaptor.forClass(Map.class);
        when(vcFormatter.format(paramsCaptor.capture())).thenReturn(
                "{\"nbf\":\"2026-07-24T06:30:00.000Z\",\"exp\":\"2031-07-24T06:30:00.000Z\",\"fullName\":\"Jane Doe\"}");
        when(mockSdJwt.createFromTemplatedJson(anyString(), eq(TEMPLATE_NAME)))
                .thenReturn("eyJhbGciOiJFUzI1NiJ9.eyJ2Y3QiOiJNb2NrIn0.~disclosure~");
        when(vcFormatter.getProofAlgorithm(TEMPLATE_NAME)).thenReturn("ES256");
        when(vcFormatter.getAppID(TEMPLATE_NAME)).thenReturn("testAppId");
        when(vcFormatter.getRefID(TEMPLATE_NAME)).thenReturn("testRefId");
        when(vcFormatter.getSignatureCryptoSuite(TEMPLATE_NAME)).thenReturn(null);

        VCResult mockVcResult = new VCResult();
        mockVcResult.setCredential("eyJhbGciOiJFUzI1NiJ9.eyJ2Y3QiOiJNb2NrIn0.sig~disclosure~");
        when(mockSdJwt.addProof(anyString(), eq(""), anyString(), anyString(), anyString(), anyString(), any()))
                .thenReturn(mockVcResult);

        VCApiTemplateIssuanceSupport.VCApiIssueResult result =
                support.issueFromTemplate(credentialSubject, config, DEFAULT_VALIDITY);

        assertEquals(VCFormats.DC_SD_JWT, result.format());
        assertEquals("eyJhbGciOiJFUzI1NiJ9.eyJ2Y3QiOiJNb2NrIn0.sig~disclosure~", result.credential());
        Map<String, Object> params = paramsCaptor.getValue();
        assertEquals("https://example.com/MockIdentityCredential", params.get(Constants.VCTYPE));
        assertEquals("https://test.issuer", params.get(Constants.ISSUER));
        Object cnf = params.get(Constants.CONFIRMATION);
        assertNotNull(cnf);
        if (cnf instanceof Map<?, ?> cnfMap) {
            assertEquals("did:jwk:eyJ...", cnfMap.get("kid"));
        } else if (cnf instanceof JSONObject cnfJson) {
            assertEquals("did:jwk:eyJ...", cnfJson.getString("kid"));
        } else {
            throw new AssertionError("Unexpected cnf type: " + cnf.getClass());
        }
        ArgumentCaptor<String> normalizedJsonCaptor = ArgumentCaptor.forClass(String.class);
        verify(mockSdJwt).createFromTemplatedJson(normalizedJsonCaptor.capture(), eq(TEMPLATE_NAME));
        assertTrue(normalizedJsonCaptor.getValue().contains("\"nbf\":"));
        assertTrue(!normalizedJsonCaptor.getValue().contains("2026-07-24T06:30:00.000Z"));
        verify(credentialFactory).getCredential(VCFormats.DC_SD_JWT);
        verify(mdocVcApiIssuanceSupport, never()).issue(any(), any(), any(), any());
    }

    @Test
    public void issueFromTemplate_omitsCnf_whenSdJwtSubjectIdAbsent() {
        CredentialConfigurationDTO config = sdJwtConfig();
        when(credentialCacheKeyGenerator.generateKeyFromCredentialConfigKeyId(config.getCredentialConfigKeyId()))
                .thenReturn(TEMPLATE_NAME);

        SDJWT mockSdJwt = mock(SDJWT.class);
        when(credentialFactory.getCredential(VCFormats.DC_SD_JWT)).thenReturn(Optional.of(mockSdJwt));
        ArgumentCaptor<Map<String, Object>> paramsCaptor = ArgumentCaptor.forClass(Map.class);
        when(vcFormatter.format(paramsCaptor.capture())).thenReturn("{\"fullName\":\"Jane Doe\"}");
        when(mockSdJwt.createFromTemplatedJson(anyString(), eq(TEMPLATE_NAME)))
                .thenReturn("eyJhbGciOiJFUzI1NiJ9.eyJ2Y3QiOiJNb2NrIn0.~");
        when(vcFormatter.getProofAlgorithm(TEMPLATE_NAME)).thenReturn("ES256");
        when(vcFormatter.getAppID(TEMPLATE_NAME)).thenReturn("testAppId");
        when(vcFormatter.getRefID(TEMPLATE_NAME)).thenReturn("testRefId");
        when(vcFormatter.getSignatureCryptoSuite(TEMPLATE_NAME)).thenReturn(null);

        VCResult mockVcResult = new VCResult();
        mockVcResult.setCredential("eyJhbGciOiJFUzI1NiJ9.eyJ2Y3QiOiJNb2NrIn0.sig~");
        when(mockSdJwt.addProof(anyString(), eq(""), anyString(), anyString(), anyString(), anyString(), any()))
                .thenReturn(mockVcResult);

        support.issueFromTemplate(Map.of("fullName", "Jane Doe"), config, DEFAULT_VALIDITY);

        assertNull(paramsCaptor.getValue().get(Constants.CONFIRMATION));
    }

    @Test
    public void issueFromTemplate_throws_whenSdJwtVctMissing() {
        CredentialConfigurationDTO config = sdJwtConfig();
        config.setSdJwtVct(null);

        CertifyException ex = assertThrows(CertifyException.class,
                () -> support.issueFromTemplate(Map.of("fullName", "Jane Doe"), config, DEFAULT_VALIDITY));
        assertEquals(ErrorConstants.DC_SD_JWT_MANDATORY_FIELDS_MISSING, ex.getErrorCode());
        verify(credentialFactory, never()).getCredential(anyString());
    }

    @Test
    public void issueFromTemplate_success_withLdpVcFormat() throws Exception {
        CredentialConfigurationDTO config = ldpConfig();
        Map<String, Object> credentialSubject = Map.of("fullName", "Jane Doe", "id", "did:example:holder");
        stubSuccessfulIssuance(config, "{\"type\":[\"VerifiableCredential\",\"FarmerCredential\"]}");

        VCApiTemplateIssuanceSupport.VCApiIssueResult result =
                support.issueFromTemplate(credentialSubject, config, DEFAULT_VALIDITY);

        assertEquals(VCFormats.LDP_VC, result.format());
        assertTrue(result.credential() instanceof JsonLDObject);
        assertNotNull(((JsonLDObject) result.credential()).getJsonObject());
        verify(credentialFactory).getCredential(VCFormats.LDP_VC);
        verify(statusListCredentialService, never()).addCredentialStatus(any(), anyString(), any());
        verify(credentialLedgerService, never()).storeLedgerEntry(any(), any(), any(), any(), any(), any());
        verify(mdocVcApiIssuanceSupport, never()).issue(any(), any(), any(), any());
    }

    @Test
    public void issueFromTemplate_success_withMsoMdocFormat() {
        CredentialConfigurationDTO config = mdocConfig();
        Map<String, Object> claims = Map.of("family_name", "Doe", "id", "did:jwk:eyJ...");
        when(mdocVcApiIssuanceSupport.issue(eq(claims), eq(config), eq(issuer), eq(DEFAULT_VALIDITY)))
                .thenReturn("base64url-mdoc-credential");

        VCApiTemplateIssuanceSupport.VCApiIssueResult result =
                support.issueFromTemplate(claims, config, DEFAULT_VALIDITY);

        assertEquals(VCFormats.MSO_MDOC, result.format());
        assertEquals("base64url-mdoc-credential", result.credential());
        verify(mdocVcApiIssuanceSupport).issue(claims, config, issuer, DEFAULT_VALIDITY);
        verify(credentialFactory, never()).getCredential(VCFormats.LDP_VC);
    }

    @Test
    public void issueFromTemplate_addsCredentialStatus_whenRevocationEnabledAndV2Context() throws Exception {
        CredentialConfigurationDTO config = ldpConfig();
        config.setContextURLs(List.of(VCDM2Constants.URL));
        when(credentialCacheKeyGenerator.generateKeyFromCredentialConfigKeyId(config.getCredentialConfigKeyId()))
                .thenReturn(TEMPLATE_NAME);
        when(vcFormatter.getCredentialStatusPurpose(TEMPLATE_NAME)).thenReturn(List.of("revocation"));
        stubCredentialSigning("{\"type\":[\"VerifiableCredential\",\"FarmerCredential\"]}");

        support.issueFromTemplate(Map.of("fullName", "Jane Doe"), config, DEFAULT_VALIDITY);

        verify(statusListCredentialService).addCredentialStatus(any(), eq("revocation"), eq(issuer));
    }

    @Test
    public void issueFromTemplate_throwsCertifyException_whenUnsignedCredentialContainsProof() {
        CredentialConfigurationDTO config = ldpConfig();
        when(credentialCacheKeyGenerator.generateKeyFromCredentialConfigKeyId(config.getCredentialConfigKeyId()))
                .thenReturn(TEMPLATE_NAME);
        when(vcFormatter.getCredentialStatusPurpose(TEMPLATE_NAME)).thenReturn(Collections.emptyList());

        W3CJsonLD mockW3CJsonLD = mock(W3CJsonLD.class);
        when(credentialFactory.getCredential(VCFormats.LDP_VC)).thenReturn(Optional.of(mockW3CJsonLD));
        when(mockW3CJsonLD.createCredential(anyMap(), eq(TEMPLATE_NAME)))
                .thenReturn("{\"type\":[\"VerifiableCredential\"],\"proof\":{}}");

        CertifyException ex = assertThrows(CertifyException.class,
                () -> support.issueFromTemplate(Map.of("fullName", "Jane Doe"), config, DEFAULT_VALIDITY));
        assertEquals(ErrorConstants.INVALID_REQUEST, ex.getErrorCode());
    }

    @Test
    public void issueFromTemplate_omitsBlankCredentialSubjectIdWhenNotProvided() throws Exception {
        CredentialConfigurationDTO config = ldpConfig();
        Map<String, Object> credentialSubject = Map.of("fullName", "Jane Doe");
        when(credentialCacheKeyGenerator.generateKeyFromCredentialConfigKeyId(config.getCredentialConfigKeyId()))
                .thenReturn(TEMPLATE_NAME);
        when(vcFormatter.getCredentialStatusPurpose(TEMPLATE_NAME)).thenReturn(Collections.emptyList());

        W3CJsonLD mockW3CJsonLD = mock(W3CJsonLD.class);
        when(credentialFactory.getCredential(VCFormats.LDP_VC)).thenReturn(Optional.of(mockW3CJsonLD));
        when(mockW3CJsonLD.createCredential(anyMap(), eq(TEMPLATE_NAME)))
                .thenReturn("{\"type\":[\"VerifiableCredential\",\"FarmerCredential\"],\"credentialSubject\":{\"id\":\"\",\"fullName\":\"Jane Doe\"}}");
        when(vcFormatter.getProofAlgorithm(TEMPLATE_NAME)).thenReturn("EdDSA");
        when(vcFormatter.getAppID(TEMPLATE_NAME)).thenReturn("testAppId");
        when(vcFormatter.getRefID(TEMPLATE_NAME)).thenReturn("testRefId");
        when(vcFormatter.getSignatureCryptoSuite(TEMPLATE_NAME)).thenReturn("Ed25519Signature2020");

        ArgumentCaptor<String> unsignedVcCaptor = ArgumentCaptor.forClass(String.class);
        VCResult mockVcResult = new VCResult();
        mockVcResult.setCredential(JsonLDObject.fromJson(
                "{\"type\":[\"VerifiableCredential\",\"FarmerCredential\"],\"credentialSubject\":{\"fullName\":\"Jane Doe\"}}"));
        when(mockW3CJsonLD.addProof(unsignedVcCaptor.capture(), eq(""), anyString(), anyString(), anyString(), anyString(), anyString()))
                .thenReturn(mockVcResult);

        support.issueFromTemplate(credentialSubject, config, DEFAULT_VALIDITY);

        JSONObject unsignedVc = new JSONObject(unsignedVcCaptor.getValue());
        assertFalse(unsignedVc.getJSONObject("credentialSubject").has("id"));
        assertEquals("Jane Doe", unsignedVc.getJSONObject("credentialSubject").getString("fullName"));
    }

    @Test
    public void issueFromTemplate_storesLedgerEntry_whenLedgerEnabled() throws Exception {
        ReflectionTestUtils.setField(support, "isLedgerEnabled", true);
        CredentialConfigurationDTO config = ldpConfig();
        Map<String, Object> credentialSubject = Map.of("fullName", "Jane Doe");
        stubSuccessfulIssuance(config, "{\"type\":[\"VerifiableCredential\",\"FarmerCredential\"]}");
        when(ledgerUtils.extractIndexedAttributes(any())).thenReturn(Map.of("fullName", "Jane Doe"));
        when(ledgerUtils.extractCredentialStatusDetails(any())).thenReturn(null);

        support.issueFromTemplate(credentialSubject, config, DEFAULT_VALIDITY);

        verify(credentialLedgerService).storeLedgerEntry(isNull(), eq(DID_URL), eq("FarmerCredential,VerifiableCredential"),
                isNull(), anyMap(), any());
    }

    @Test
    public void issueFromTemplate_usesClientValidityInTemplateParams() throws Exception {
        CredentialConfigurationDTO config = ldpConfig();
        when(credentialCacheKeyGenerator.generateKeyFromCredentialConfigKeyId(config.getCredentialConfigKeyId()))
                .thenReturn(TEMPLATE_NAME);
        when(vcFormatter.getCredentialStatusPurpose(TEMPLATE_NAME)).thenReturn(Collections.emptyList());

        W3CJsonLD mockW3CJsonLD = mock(W3CJsonLD.class);
        when(credentialFactory.getCredential(VCFormats.LDP_VC)).thenReturn(Optional.of(mockW3CJsonLD));
        ArgumentCaptor<Map<String, Object>> paramsCaptor = ArgumentCaptor.forClass(Map.class);
        when(mockW3CJsonLD.createCredential(paramsCaptor.capture(), eq(TEMPLATE_NAME)))
                .thenReturn("{\"type\":[\"VerifiableCredential\",\"FarmerCredential\"]}");
        when(vcFormatter.getProofAlgorithm(TEMPLATE_NAME)).thenReturn("EdDSA");
        when(vcFormatter.getAppID(TEMPLATE_NAME)).thenReturn("testAppId");
        when(vcFormatter.getRefID(TEMPLATE_NAME)).thenReturn("testRefId");
        when(vcFormatter.getSignatureCryptoSuite(TEMPLATE_NAME)).thenReturn("Ed25519Signature2020");
        VCResult mockVcResult = new VCResult();
        mockVcResult.setCredential(JsonLDObject.fromJson("{\"type\":[\"VerifiableCredential\",\"FarmerCredential\"]}"));
        when(mockW3CJsonLD.addProof(anyString(), eq(""), anyString(), anyString(), anyString(), anyString(), anyString()))
                .thenReturn(mockVcResult);

        VcApiValidityResolver.ValidityWindow clientValidity =
                new VcApiValidityResolver.ValidityWindow("2026-07-24T06:30:00.000Z", "2031-07-24T06:30:00.000Z");
        support.issueFromTemplate(Map.of("fullName", "Jane Doe"), config, clientValidity);

        Map<String, Object> params = paramsCaptor.getValue();
        assertEquals("2026-07-24T06:30:00.000Z", params.get(VCDM2Constants.VALID_FROM));
        assertEquals("2031-07-24T06:30:00.000Z", params.get(VCDM2Constants.VALID_UNTIL));
    }

    @Test
    public void issueFromTemplate_addsCredentialId_whenIdPrefixConfigured() throws Exception {
        ReflectionTestUtils.setField(support, "idPrefix", "urn:uuid:");
        CredentialConfigurationDTO config = ldpConfig();
        when(credentialCacheKeyGenerator.generateKeyFromCredentialConfigKeyId(config.getCredentialConfigKeyId()))
                .thenReturn(TEMPLATE_NAME);
        when(vcFormatter.getCredentialStatusPurpose(TEMPLATE_NAME)).thenReturn(Collections.emptyList());

        W3CJsonLD mockW3CJsonLD = mock(W3CJsonLD.class);
        when(credentialFactory.getCredential(VCFormats.LDP_VC)).thenReturn(Optional.of(mockW3CJsonLD));
        ArgumentCaptor<Map<String, Object>> paramsCaptor = ArgumentCaptor.forClass(Map.class);
        when(mockW3CJsonLD.createCredential(paramsCaptor.capture(), eq(TEMPLATE_NAME)))
                .thenReturn("{\"type\":[\"VerifiableCredential\",\"FarmerCredential\"]}");
        when(vcFormatter.getProofAlgorithm(TEMPLATE_NAME)).thenReturn("EdDSA");
        when(vcFormatter.getAppID(TEMPLATE_NAME)).thenReturn("testAppId");
        when(vcFormatter.getRefID(TEMPLATE_NAME)).thenReturn("testRefId");
        when(vcFormatter.getSignatureCryptoSuite(TEMPLATE_NAME)).thenReturn("Ed25519Signature2020");
        VCResult mockVcResult = new VCResult();
        mockVcResult.setCredential(JsonLDObject.fromJson("{\"type\":[\"VerifiableCredential\",\"FarmerCredential\"]}"));
        when(mockW3CJsonLD.addProof(anyString(), eq(""), anyString(), anyString(), anyString(), anyString(), anyString()))
                .thenReturn(mockVcResult);

        support.issueFromTemplate(Map.of("fullName", "Jane Doe"), config, DEFAULT_VALIDITY);

        Object credentialId = paramsCaptor.getValue().get("credentialId");
        assertNotNull(credentialId);
        assertTrue(credentialId.toString().startsWith("urn:uuid:"));
    }

    @Test
    public void issueFromTemplate_throws_whenTemplateClaimMissing() {
        CredentialConfigurationDTO config = mdocConfig();
        String templateJson = "{\"nameSpaces\":{\"org.iso.18013.5.1\":["
                + "{\"elementValue\":\"${family_name}\"},"
                + "{\"elementValue\":\"${given_name}\"},"
                + "{\"elementValue\":\"${birth_date}\"}]}}";
        config.setVcTemplate(org.apache.commons.codec.binary.Base64.encodeBase64String(
                templateJson.getBytes(java.nio.charset.StandardCharsets.UTF_8)));

        CertifyException ex = assertThrows(CertifyException.class,
                () -> support.issueFromTemplate(Map.of("family_name", "Doe", "given_name", "Jane"), config,
                        DEFAULT_VALIDITY));
        assertEquals(ErrorConstants.MISSING_MANDATORY_CLAIM, ex.getErrorCode());
        verify(mdocVcApiIssuanceSupport, never()).issue(any(), any(), any(), any());
    }

    private CredentialConfigurationDTO ldpConfig() {
        CredentialConfigurationDTO config = new CredentialConfigurationDTO();
        config.setCredentialConfigKeyId("farmer-credential");
        config.setCredentialFormat(VCFormats.LDP_VC);
        config.setCredentialTypes(List.of("VerifiableCredential", "FarmerCredential"));
        config.setContextURLs(List.of("https://www.w3.org/2018/credentials/v1"));
        config.setIssuerId("farmer");
        return config;
    }

    private CredentialConfigurationDTO mdocConfig() {
        CredentialConfigurationDTO config = new CredentialConfigurationDTO();
        config.setCredentialConfigKeyId("mdl-credential");
        config.setCredentialFormat(VCFormats.MSO_MDOC);
        config.setDocType("org.iso.18013.5.1.mDL");
        config.setIssuerId("farmer");
        return config;
    }

    private CredentialConfigurationDTO sdJwtConfig() {
        CredentialConfigurationDTO config = new CredentialConfigurationDTO();
        config.setCredentialConfigKeyId("sdjwt-credential");
        config.setCredentialFormat(VCFormats.DC_SD_JWT);
        config.setSdJwtVct("https://example.com/MockIdentityCredential");
        config.setSignatureAlgo("ES256");
        config.setIssuerId("farmer");
        return config;
    }

    private void stubSuccessfulIssuance(CredentialConfigurationDTO config, String signedJson) throws Exception {
        when(credentialCacheKeyGenerator.generateKeyFromCredentialConfigKeyId(config.getCredentialConfigKeyId()))
                .thenReturn(TEMPLATE_NAME);
        when(vcFormatter.getCredentialStatusPurpose(TEMPLATE_NAME)).thenReturn(Collections.emptyList());
        stubCredentialSigning(signedJson);
    }

    private void stubCredentialSigning(String signedJson) throws Exception {
        W3CJsonLD mockW3CJsonLD = mock(W3CJsonLD.class);
        when(credentialFactory.getCredential(VCFormats.LDP_VC)).thenReturn(Optional.of(mockW3CJsonLD));
        when(mockW3CJsonLD.createCredential(anyMap(), eq(TEMPLATE_NAME)))
                .thenReturn("{\"type\":[\"VerifiableCredential\",\"FarmerCredential\"]}");
        when(vcFormatter.getProofAlgorithm(TEMPLATE_NAME)).thenReturn("EdDSA");
        when(vcFormatter.getAppID(TEMPLATE_NAME)).thenReturn("testAppId");
        when(vcFormatter.getRefID(TEMPLATE_NAME)).thenReturn("testRefId");
        when(vcFormatter.getSignatureCryptoSuite(TEMPLATE_NAME)).thenReturn("Ed25519Signature2020");

        VCResult mockVcResult = new VCResult();
        mockVcResult.setCredential(JsonLDObject.fromJson(signedJson));
        when(mockW3CJsonLD.addProof(anyString(), eq(""), anyString(), anyString(), anyString(), anyString(), anyString()))
                .thenReturn(mockVcResult);
    }
}
