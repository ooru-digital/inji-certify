package io.mosip.certify.utils;

import co.nstant.in.cbor.CborDecoder;
import co.nstant.in.cbor.CborEncoder;
import co.nstant.in.cbor.CborException;
import co.nstant.in.cbor.model.*;

import java.io.ByteArrayOutputStream;

import io.mosip.certify.config.MDocConfig;
import io.mosip.certify.core.constants.Constants;
import io.mosip.certify.core.constants.ErrorConstants;
import io.mosip.certify.core.constants.VCDM2Constants;
import io.mosip.certify.core.exception.CertifyException;
import io.mosip.certify.mdoc.MdocDsKeyMaterial;
import io.mosip.certify.mdoc.MdocLocalDsCoseSigner;
import io.mosip.kernel.core.keymanager.model.CertificateEntry;
import io.mosip.kernel.keymanagerservice.dto.KeyPairGenerateResponseDto;
import io.mosip.kernel.keymanagerservice.dto.SignatureCertificate;
import io.mosip.kernel.keymanagerservice.service.KeymanagerService;
import lombok.extern.slf4j.Slf4j;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.regex.Pattern;
import java.util.*;
import java.util.Map;
import java.util.Optional;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * Utility class for mDoc (Mobile Document) specific operations.
 * Provides helper methods for mDoc structure creation and manipulation.
 */
@Slf4j
@Component
public class MDocProcessor {

    /**
     * ISO/IEC 18013-5: ValidityInfo timestamps shall not use fractions of seconds
     * and shall use a UTC offset of 00:00, as indicated by the character "Z".
     */
    private static final DateTimeFormatter VALIDITY_INFO_DATETIME_FORMATTER =
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'");

    private static final String MDL_NAMESPACE = "org.iso.18013.5.1";

    /**
     * mDL data elements ISO/IEC 18013-5 Table 5 types as bstr. A JSON template can only carry them as
     * text, so they are written there base64 (or base64url, optionally as a data: URI) and decoded here.
     */
    private static final Set<String> MDL_BSTR_ELEMENTS = Set.of("portrait", "signature_usual_mark");
    private static final Pattern MDL_BIOMETRIC_TEMPLATE = Pattern.compile("biometric_template_[a-z0-9]+(_[a-z0-9]+)*");

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private MDocConfig mDocConfig;

    @Autowired
    private KeymanagerService keymanagerService;

    @Autowired
    private MdocLocalDsCoseSigner mdocLocalDsCoseSigner;

    /**
     * Process templated JSON to create final mDoc structure
     */
    public Map<String, Object> processTemplatedJson(String templatedJSON, Map<String, Object> templateParams) {
        try {
            JsonNode templateNode = objectMapper.readTree(templatedJSON);
            Map<String, Object> finalMDoc = new HashMap<>();

            JsonNode validityInfo = Objects.requireNonNull(
                    templateNode.get(Constants.VALIDITY_INFO),
                    "Missing validity info"
            );

            Map<String, Object> validity = objectMapper.convertValue(validityInfo, Map.class);

            String validFromValue = Objects.requireNonNull(
                    (String) validity.get(VCDM2Constants.VALID_FROM),
                    "Missing validFrom"
            );
            // ISO/IEC 18013-5 9.1.2.4: the MSO always carries signed. Templates written before
            // it was templated leave it out; it is then the signing time, as ${_signed} gives.
            String signedValue = (String) validity.getOrDefault(Constants.SIGNED, "${_signed}");
            String validUntilValue = Objects.requireNonNull(
                    (String) validity.get(VCDM2Constants.VALID_UNTIL),
                    "Missing validUntil"
            );

            ZonedDateTime currentTime = ZonedDateTime.now(ZoneOffset.UTC);
            String formattedCurrentTime = currentTime.format(VALIDITY_INFO_DATETIME_FORMATTER);

            if ("${_validFrom}".equals(validFromValue)) {
                validity.put(VCDM2Constants.VALID_FROM, createCBORTaggedDateTime(formattedCurrentTime));
            }
            if ("${_signed}".equals(signedValue)) {
                validity.put(Constants.SIGNED, createCBORTaggedDateTime(formattedCurrentTime));
            }
            if ("${_validUntil}".equals(validUntilValue)) {
                String futureTime = currentTime.plusYears(mDocConfig.getValidityPeriodYears())
                        .format(VALIDITY_INFO_DATETIME_FORMATTER);
                validity.put(VCDM2Constants.VALID_UNTIL, createCBORTaggedDateTime(futureTime));
            }

            finalMDoc.put(Constants.VALIDITY_INFO, validity);

            if (templateParams.containsKey(Constants.DID_URL)) {
                finalMDoc.put("_issuer", templateParams.get(Constants.DID_URL));
            }
            String docType = Objects.requireNonNull(templateNode.get(Constants.DOCTYPE), "Missing docType").asText();
            finalMDoc.put("_docType", docType);
            if (templateParams.containsKey(Constants._HOLDER_ID)) {
                finalMDoc.put(Constants._HOLDER_ID, templateParams.get(Constants._HOLDER_ID));
            }

            // Process namespaces
            Map<String, Object> nameSpaces = new HashMap<>();

            if (templateNode.has(Constants.NAMESPACES)) {
                JsonNode nameSpacesNode = templateNode.get(Constants.NAMESPACES);
                nameSpacesNode.fieldNames().forEachRemaining(namespaceName -> {
                    JsonNode namespaceItems = nameSpacesNode.get(namespaceName);
                    List<Map<String, Object>> processedItems = processNamespaceItems(namespaceItems);
                    nameSpaces.put(namespaceName, processedItems);
                });
            }
            finalMDoc.put(Constants.NAMESPACES, nameSpaces);

            return finalMDoc;

        } catch (Exception e) {
            log.error("Error processing templated JSON: {}", e.getMessage(), e);
            throw new CertifyException(ErrorConstants.MDOC_TEMPLATE_PROCESSING_FAILED, "Error processing templated JSON: " + e.getMessage());
        }
    }

    /**
     * Process items within a namespace
     */
    private List<Map<String, Object>> processNamespaceItems(JsonNode namespaceItems) {
        List<Map<String, Object>> processedItems = new ArrayList<>();

        // First, add all items from template
        for (JsonNode item : namespaceItems) {
            Map<String, Object> itemMap = new HashMap<>();
            itemMap.put(Constants.DIGEST_ID, item.get(Constants.DIGEST_ID).asInt());
            itemMap.put(Constants.ELEMENT_IDENTIFIER, item.get(Constants.ELEMENT_IDENTIFIER).asText());

            // Handle elementValue which could be string or complex object
            JsonNode elementValue = item.get(Constants.ELEMENT_VALUE);
            if (elementValue.isTextual()) {
                itemMap.put(Constants.ELEMENT_VALUE, elementValue.asText());
            } else {
                // Convert complex objects (like driving_privileges)
                Object value = objectMapper.convertValue(elementValue, Object.class);
                itemMap.put(Constants.ELEMENT_VALUE, value);
            }

            processedItems.add(itemMap);
        }

        return processedItems;
    }

    /**
     * Adds random salts to each data element
     */
    public static Map<String, Object> addRandomSalts(Map<String, Object> mDocJson) {
        Map<String, Object> nameSpaces = (Map<String, Object>) mDocJson.get(Constants.NAMESPACES);
        Map<String, Object> saltedNamespaces = new HashMap<>();

        for (Map.Entry<String, Object> namespaceEntry : nameSpaces.entrySet()) {
            String namespaceName = namespaceEntry.getKey();
            List<Map<String, Object>> elements = (List<Map<String, Object>>) namespaceEntry.getValue();

            List<Map<String, Object>> saltedElements = new ArrayList<>();

            SecureRandom sr = new SecureRandom();
            for (Map<String, Object> element : elements) {
                // Generate 24-byte random salt
                byte[] randomSalt = new byte[24];
                sr.nextBytes(randomSalt);

                // Clone element with random salt as hex string
                Map<String, Object> saltedElement = new HashMap<>(element);
                saltedElement.put("random", randomSalt);

                saltedElements.add(saltedElement);
            }

            saltedNamespaces.put(namespaceName, saltedElements);
        }

        return saltedNamespaces;
    }

    /**
     * Calculates SHA-256 digests for salted elements
     */
    public static Map<String, Object> calculateDigests
    (Map<String, Object> saltedNamespaces, Map<String, Map<Integer, byte[]>> namespaceDigests) throws Exception {

        Map<String, Object> taggedNamespaces = new HashMap<>();

        for (Map.Entry<String, Object> namespaceEntry : saltedNamespaces.entrySet()) {
            String namespaceName = namespaceEntry.getKey();
            List<Map<String, Object>> elements = (List<Map<String, Object>>) namespaceEntry.getValue();

            List<Object> taggedElements = new ArrayList<>();
            Map<Integer, byte[]> digestMap = new HashMap<>();

            for (Map<String, Object> element : elements) {
                element = withIsoElementType(namespaceName, element);
                // 1) Encode element (IssuerSignedItem) to CBOR
                ByteArrayOutputStream innerBaos = new ByteArrayOutputStream();
                new CborEncoder(innerBaos).encode(convertToDataItem(preprocessForCBOR(element)));
                byte[] elementCbor = innerBaos.toByteArray();

                // 2) Build Tag(24) DataItem for final structure (IssuerSignedItemBytes)
                ByteString tag24Value = new ByteString(elementCbor);
                tag24Value.setTag(Constants.CBOR_TAG_ENCODED_CBOR);
                taggedElements.add(tag24Value);

                // 3) Calculate digest over Tag(24) encoded bytes
                ByteArrayOutputStream outerBaos = new ByteArrayOutputStream();
                new CborEncoder(outerBaos).encode(tag24Value);
                byte[] taggedCbor = outerBaos.toByteArray();
                byte[] digest = MessageDigest.getInstance("SHA-256").digest(taggedCbor);
                digestMap.put((Integer) element.get(Constants.DIGEST_ID), digest);
            }

            taggedNamespaces.put(namespaceName, taggedElements);
            namespaceDigests.put(namespaceName, digestMap);
        }

        return taggedNamespaces;
    }

    /**
     * Returns the element with its value converted to the CBOR type ISO/IEC 18013-5 defines for it when
     * the template could not express that type in JSON (byte strings). Other elements are returned as-is.
     */
    static Map<String, Object> withIsoElementType(String namespace, Map<String, Object> element) {
        if (!MDL_NAMESPACE.equals(namespace)) {
            return element;
        }
        Object identifier = element.get(Constants.ELEMENT_IDENTIFIER);
        Object value = element.get(Constants.ELEMENT_VALUE);
        if (!(identifier instanceof String id) || !(value instanceof String text)
                || !(MDL_BSTR_ELEMENTS.contains(id) || MDL_BIOMETRIC_TEMPLATE.matcher(id).matches())) {
            return element;
        }
        Map<String, Object> typed = new HashMap<>(element);
        typed.put(Constants.ELEMENT_VALUE, decodeBase64Text(id, text));
        return typed;
    }

    private static byte[] decodeBase64Text(String elementIdentifier, String text) {
        String data = text.trim();
        int comma = data.indexOf(',');
        if (data.startsWith("data:") && comma > 0) {
            data = data.substring(comma + 1);
        }
        data = data.replaceAll("\\s", "");
        try {
            return data.indexOf('-') >= 0 || data.indexOf('_') >= 0
                    ? Base64.getUrlDecoder().decode(data)
                    : Base64.getDecoder().decode(data);
        } catch (IllegalArgumentException e) {
            throw new CertifyException(ErrorConstants.MDOC_TEMPLATE_PROCESSING_FAILED,
                    "mDL element '" + elementIdentifier + "' is a byte string and must be given as base64: " + e.getMessage());
        }
    }

    public static byte[] encodeToCBOR(Object obj) throws Exception {
        try {
            Object preprocessedData = preprocessForCBOR(obj);
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            CborEncoder encoder = new CborEncoder(baos);
            encoder.encode(convertToDataItem(preprocessedData));
            return baos.toByteArray();
        } catch (Exception e) {
            log.error("Error encoding to CBOR: {}", e.getMessage(), e);
            throw new Exception("CBOR encoding failed: " + e.getMessage(), e);
        }
    }

    public static byte[] encodeToTaggedCBOR(Object obj) throws Exception {
        try {
            byte[] innerCborBytes = encodeToCBOR(obj);

            // Format: #6.24(bstr .cbor convertToDataItem(preprocessedData))
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            CborEncoder encoder = new CborEncoder(baos);
            ByteString taggedCbor = new ByteString(innerCborBytes);
            taggedCbor.setTag(24);
            encoder.encode(taggedCbor);

            return baos.toByteArray();
        } catch (Exception e) {
            log.error("Error encoding to CBOR: {}", e.getMessage(), e);
            throw new Exception("CBOR encoding failed: " + e.getMessage(), e);
        }
    }

    /**
     * Preprocesses objects for CBOR encoding (handles dates, byte arrays, etc.)
     */
    private static Object preprocessForCBOR(Object obj) {
        if (obj == null) {
            return null;
        }

        // Handle byte arrays directly - don't convert to hex
        if (obj instanceof byte[]) {
            return obj;
        }

        if (obj instanceof String) {
            String str = (String) obj;
            if (isDateOnlyString(str)) {
                return createCBORTaggedDate(str);
            }
            return str;
        }

        if (obj instanceof Map) {
            Map<Object, Object> map = (Map<Object, Object>) obj;
            Map<Object, Object> processedMap = new HashMap<>();

            for (Map.Entry<Object, Object> entry : map.entrySet()) {
                Object processedKey = preprocessForCBOR(entry.getKey());
                Object processedValue = preprocessForCBOR(entry.getValue());
                processedMap.put(processedKey, processedValue);
            }
            return processedMap;
        }

        if (obj instanceof List) {
            List<Object> list = (List<Object>) obj;
            List<Object> processedList = new ArrayList<>();
            for (Object item : list) {
                processedList.add(preprocessForCBOR(item));
            }
            return processedList;
        }

        return obj; // Return as-is for primitives
    }

    private static DataItem convertToDataItem(Object obj) {
        if (obj instanceof DataItem di) {
            return di;
        }
        if (obj == null) {
            return SimpleValue.NULL;
        }
        if (obj instanceof String) {
            return new UnicodeString((String) obj);
        }
        if (obj instanceof Integer) {
            int value = (Integer) obj;
            if (value < 0) {
                return new NegativeInteger(value);
            } else {
                return new UnsignedInteger(value);
            }
        }
        if (obj instanceof Long) {
            long value = (Long) obj;
            if (value < 0) {
                return new NegativeInteger(value);
            } else {
                return new UnsignedInteger(value);
            }
        }
        if (obj instanceof Boolean) {
            return (Boolean) obj ? SimpleValue.TRUE : SimpleValue.FALSE;
        }
        if (obj instanceof Double) {
            return new DoublePrecisionFloat((Double) obj);
        }
        if (obj instanceof Float) {
            return new SinglePrecisionFloat((Float) obj);
        }
        if (obj instanceof byte[]) {
            return new ByteString((byte[]) obj);
        }
        if (obj instanceof java.util.Map && ((java.util.Map<?, ?>) obj).containsKey(Constants.__CBOR_TAG)) {
            java.util.Map<?, ?> taggedMap = (java.util.Map<?, ?>) obj;
            int tag = (Integer) taggedMap.get(Constants.__CBOR_TAG);
            Object value = taggedMap.get(Constants.__CBOR_VALUE);
            DataItem dataItem = convertToDataItem(value);
            dataItem.setTag(tag);  // This correctly sets the tag
            return dataItem;
        }
        if (obj instanceof java.util.Map) {
            co.nstant.in.cbor.model.Map map = new co.nstant.in.cbor.model.Map();
            for (Object entry : ((java.util.Map<?, ?>) obj).entrySet()) {
                java.util.Map.Entry<?, ?> mapEntry = (java.util.Map.Entry<?, ?>) entry;
                DataItem keyItem = convertToDataItem(mapEntry.getKey());
                DataItem valueItem = convertToDataItem(mapEntry.getValue());
                map.put(keyItem, valueItem);
            }
            return map;
        }
        if (obj instanceof List) {
            Array array = new Array();
            for (Object item : (List<?>) obj) {
                array.add(convertToDataItem(item));
            }
            return array;
        }
        // For any other type, convert to string
        return new UnicodeString(obj.toString());
    }


    /**
     * Checks if a string represents a date-only value (YYYY-MM-DD)
     */
    private static boolean isDateOnlyString(String str) {
        try {
            LocalDate.parse(str, DateTimeFormatter.ISO_LOCAL_DATE);
            return str.matches("\\d{4}-\\d{2}-\\d{2}");
        } catch (DateTimeParseException e) {
            return false;
        }
    }

    /**
     * Creates a CBOR tagged date (tag 1004) for date-only strings (full-date).
     */
    private static Map<String, Object> createCBORTaggedDate(String dateStr) {
        Map<String, Object> taggedDate = new HashMap<>();
        taggedDate.put(Constants.__CBOR_TAG, 1004);
        taggedDate.put(Constants.__CBOR_VALUE, dateStr);
        return taggedDate;
    }

    /**
     * Creates a CBOR tagged datetime (tag 0) for datetime strings (RFC 3339 format)
     * RFC 8610: tdate = #6.0(tstr) where tstr = #3
     * This wraps full datetime timestamps in Tag 0 as per mso_mdoc specification
     */
    private static Map<String, Object> createCBORTaggedDateTime(String dateTimeStr) {
        Map<String, Object> taggedDate = new HashMap<>();
        taggedDate.put(Constants.__CBOR_TAG, 0);
        taggedDate.put(Constants.__CBOR_VALUE, dateTimeStr);
        return taggedDate;
    }

    /**
     * Creates the Mobile Security Object (MSO) structure.
     * <p>
     * {@code validityInfo} dates are stored as CBOR tdate markers (tag 0) so
     * {@link #encodeToCBOR} emits ISO/IEC 18013-5–conformant encoding.
     */
    public Map<String, Object> createMobileSecurityObject
    (Map<String, Object> mDocJson, Map<String, Map<Integer, byte[]>> namespaceDigests) throws Exception {

        Map<String, Object> mso = new HashMap<>();
        mso.put("version", mDocConfig.getMsoVersion());
        mso.put("digestAlgorithm", mDocConfig.getDigestAlgorithm());

        // Create valueDigests structure
        Map<String, Object> nameSpacesDigests = new HashMap<>();
        nameSpacesDigests.putAll(namespaceDigests);

        mso.put("valueDigests", nameSpacesDigests);
        mso.put(Constants.DOCTYPE, mDocJson.get("_docType"));

        mso.put(Constants.VALIDITY_INFO, buildValidityInfo(mDocJson));

        // Add device key info (placeholder - should be from wallet's PoP)
        Map<String, Object> deviceKeyInfo = createDeviceKeyInfo(mDocJson.get(Constants._HOLDER_ID));
        mso.put("deviceKeyInfo", deviceKeyInfo);

        return mso;
    }

    /**
     * Builds ISO ValidityInfo with signed/validFrom/validUntil as CBOR tdates (tag 0).
     */
    private Map<String, Object> buildValidityInfo(Map<String, Object> mDocJson) {
        ZonedDateTime now = ZonedDateTime.now(ZoneOffset.UTC);
        Map<String, Object> original = Map.of();
        if (mDocJson.get(Constants.VALIDITY_INFO) instanceof Map<?, ?> templateValidity) {
            @SuppressWarnings("unchecked")
            Map<String, Object> typed = (Map<String, Object>) templateValidity;
            original = typed;
        }

        String signed = now.format(VALIDITY_INFO_DATETIME_FORMATTER);
        String until = now.plusYears(mDocConfig.getValidityPeriodYears()).format(VALIDITY_INFO_DATETIME_FORMATTER);
        Map<String, Object> validityInfo = new HashMap<>();
        validityInfo.put(Constants.SIGNED, toTdate(original.get(Constants.SIGNED), signed));
        validityInfo.put(VCDM2Constants.VALID_FROM, toTdate(original.get(VCDM2Constants.VALID_FROM), signed));
        validityInfo.put(VCDM2Constants.VALID_UNTIL, toTdate(original.get(VCDM2Constants.VALID_UNTIL), until));
        return validityInfo;
    }

    /** Keeps an already tagged value, tags a plain date-time, and falls back when absent. */
    private static Object toTdate(Object value, String fallback) {
        if (value instanceof Map<?, ?>) {
            return value;
        }
        boolean present = value instanceof String text && !text.isBlank();
        return createCBORTaggedDateTime(present ? (String) value : fallback);
    }

    /**
     * Encodes MSO as MobileSecurityObjectBytes for use as COSE_Sign1 payload:
     * {@code #6.24(bstr .cbor MobileSecurityObject)}.
     *
     * @return CBOR bytes of the tagged embedded MSO (to place in COSE payload bstr / Sig_structure)
     */
    public static byte[] encodeMsoAsCosePayload(Map<String, Object> mso) throws Exception {
        return encodeToTaggedCBOR(mso);
    }

    /**
     * Creates device key info structure (placeholder implementation)
     */
    private static Map<String, Object> createDeviceKeyInfo(Object deviceInfo) throws Exception {
        if (deviceInfo == null) {
            throw new IllegalArgumentException("Device info (holder ID) is required for mDoc credential");
        }
        String deviceKeyEncoded = deviceInfo.toString();
        if (deviceKeyEncoded.startsWith(Constants.DID_JWK_PREFIX)) {
            deviceKeyEncoded = deviceKeyEncoded.substring(Constants.DID_JWK_PREFIX.length());
            // Drop the DID URL fragment (#0 or any other): it selects a verification method and is
            // not part of the encoded key. replace("#0", "") missed other fragments and could also
            // remove "#0" from the middle of the value.
            int fragment = deviceKeyEncoded.indexOf('#');
            if (fragment >= 0) {
                deviceKeyEncoded = deviceKeyEncoded.substring(0, fragment);
            }
        }

        byte[] decodedBytes = Base64.getUrlDecoder().decode(deviceKeyEncoded);
        String decodedJson = new String(decodedBytes);

        ObjectMapper mapper = new ObjectMapper();
        Map<String, Object> jwk = mapper.readValue(decodedJson, Map.class);

        Map<Object, Object> coseKey = new HashMap<>();
        coseKey.put(1, 2);  // kty: EC2
        coseKey.put(3, -7); // alg: ES256 (ECDSA with SHA-256)

        if (jwk.containsKey("kid")) {
            // Pass through the key ID if it exists in the source JWK
            coseKey.put(2, ((String) jwk.get("kid")).getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }


        // Map curve
        String crv = (String) jwk.get("crv");
        switch (crv) {
            case "P-256" -> coseKey.put(-1, 1);
            case "P-384" -> coseKey.put(-1, 2);
            case "P-521" -> coseKey.put(-1, 3);
            case null, default -> throw new IllegalArgumentException("Unsupported curve for EC2 key type: " + crv);
        }

        coseKey.put(-2, Base64.getUrlDecoder().decode((String) jwk.get("x")));
        if (jwk.containsKey("y")) {
            coseKey.put(-3, Base64.getUrlDecoder().decode((String) jwk.get("y")));
        }

        Map<String, Object> deviceKeyInfo = new HashMap<>();
        deviceKeyInfo.put("deviceKey", coseKey);
        return deviceKeyInfo;
    }

    /**
     * Signs the MSO using the private key stored in KeyManager and the uploaded DS certificate.
     * This avoids KeyManager's COSE wrapper embedding a stale ROOT-issued certificate and ensures
     * {@code x5chain[0]} reflects the rebuilt DS certificate uploaded by Certify.
     */
    public byte[] signMSO(Map<String, Object> mso, String appID, String refID, String signAlgorithm) throws Exception {
        try {
            MdocDsKeyMaterial keyMaterial = loadDsKeyMaterialFromKeyManager(appID, refID);
            return signMSOWithLocalDs(mso, keyMaterial, mdocLocalDsCoseSigner);
        } catch (CertifyException e) {
            log.error("Error during COSE signing: {}", e.getMessage(), e);
            throw new CertifyException(ErrorConstants.VC_SIGNING_ERROR, "COSE signing failed: " + e.getMessage());
        }
    }

    /**
     * Signs the MSO using a local Document Signer key/cert (VC API mdoc path; no KeyManager).
     * Payload is MobileSecurityObjectBytes ({@code #6.24(bstr .cbor MSO)}).
     */
    public byte[] signMSOWithLocalDs(Map<String, Object> mso, MdocDsKeyMaterial keyMaterial,
                                     MdocLocalDsCoseSigner localDsCoseSigner) throws Exception {
        roundValidityTimesForUnlinkability(mso, keyMaterial.certificate());
        capValidUntilAtCertificateExpiry(mso, keyMaterial.certificate());
        byte[] cosePayload = encodeMsoAsCosePayload(mso);
        return localDsCoseSigner.sign(cosePayload, keyMaterial);
    }

    /**
     * RFC 9901 section 10.1: precise issuance times let verifiers link credentials issued together, so
     * signed, validFrom and validUntil are rounded down to the start of their UTC day. signed and validFrom
     * are never moved before the document signer certificate's notBefore, since ISO/IEC 18013-5 9.3.1
     * requires the MSO to be signed within the certificate's validity; on the day a new DS certificate is
     * issued, that notBefore is the shared value instead.
     */
    @SuppressWarnings("unchecked")
    static void roundValidityTimesForUnlinkability(Map<String, Object> mso, X509Certificate dsCertificate) {
        if (mso == null || !(mso.get(Constants.VALIDITY_INFO) instanceof Map<?, ?> validityInfo)) {
            return;
        }
        Instant notBefore = dsCertificate == null ? null : dsCertificate.getNotBefore().toInstant();
        for (String field : List.of(Constants.SIGNED, VCDM2Constants.VALID_FROM, VCDM2Constants.VALID_UNTIL)) {
            Object value = validityInfo.get(field);
            Object text = value instanceof Map<?, ?> tagged ? tagged.get(Constants.__CBOR_VALUE) : value;
            if (!(text instanceof String timeText)) {
                continue;
            }
            Instant rounded;
            try {
                rounded = Instant.parse(timeText).truncatedTo(ChronoUnit.DAYS);
            } catch (DateTimeParseException e) {
                continue;
            }
            if (notBefore != null && !VCDM2Constants.VALID_UNTIL.equals(field) && rounded.isBefore(notBefore)) {
                rounded = notBefore;
            }
            ((Map<String, Object>) validityInfo).put(field, createCBORTaggedDateTime(
                    VALIDITY_INFO_DATETIME_FORMATTER.format(rounded.atZone(ZoneOffset.UTC))));
        }
    }

    /**
     * ISO/IEC 18013-5 9.3.1: a reader may reject an mdoc whose MSO validUntil is after the notAfter of
     * the document signer certificate, so validUntil is brought back to that notAfter when it is later.
     */
    @SuppressWarnings("unchecked")
    static void capValidUntilAtCertificateExpiry(Map<String, Object> mso, X509Certificate dsCertificate) {
        if (mso == null || dsCertificate == null
                || !(mso.get(Constants.VALIDITY_INFO) instanceof Map<?, ?> validityInfo)) {
            return;
        }
        Object validUntil = validityInfo.get(VCDM2Constants.VALID_UNTIL);
        Object text = validUntil instanceof Map<?, ?> tagged ? tagged.get(Constants.__CBOR_VALUE) : validUntil;
        if (!(text instanceof String untilText)) {
            return;
        }
        Instant notAfter = dsCertificate.getNotAfter().toInstant();
        Instant until;
        try {
            until = Instant.parse(untilText);
        } catch (DateTimeParseException e) {
            return;
        }
        if (!until.isAfter(notAfter)) {
            return;
        }
        String capped = VALIDITY_INFO_DATETIME_FORMATTER.format(notAfter.atZone(ZoneOffset.UTC));
        log.info("Capping MSO validUntil {} at the document signer certificate's notAfter {}", untilText, capped);
        ((Map<String, Object>) validityInfo).put(VCDM2Constants.VALID_UNTIL, createCBORTaggedDateTime(capped));
    }

    private MdocDsKeyMaterial loadDsKeyMaterialFromKeyManager(String appId, String refId) throws Exception {
        SignatureCertificate signatureCertificate =
                keymanagerService.getSignatureCertificate(appId, Optional.of(refId), ZonedDateTime.now(ZoneOffset.UTC).toString());
        CertificateEntry<X509Certificate, PrivateKey> entry = signatureCertificate.getCertificateEntry();
        if (entry == null || entry.getPrivateKey() == null) {
            throw new CertifyException(ErrorConstants.VC_SIGNING_ERROR,
                    "KeyManager returned incomplete DS private key material for " + appId + "/" + refId);
        }

        KeyPairGenerateResponseDto certificateResponse = keymanagerService.getCertificate(appId, Optional.of(refId));
        if (certificateResponse == null || certificateResponse.getCertificate() == null || certificateResponse.getCertificate().isBlank()) {
            throw new CertifyException(ErrorConstants.VC_SIGNING_ERROR,
                    "KeyManager returned no DS certificate for " + appId + "/" + refId);
        }

        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        X509Certificate dsCertificate = (X509Certificate) factory.generateCertificate(
                new ByteArrayInputStream(certificateResponse.getCertificate().getBytes(StandardCharsets.UTF_8)));
        return new MdocDsKeyMaterial(entry.getPrivateKey(), dsCertificate);
    }

    /**
     * Ensures COSE_Sign1 bytes are untagged. KeyManager may return CBOR tag 18
     * ({@code COSE_Sign1_Tagged}); ISO/IEC 18013-5 requires untagged issuerAuth.
     */
    static byte[] ensureUntaggedCoseSign1(byte[] coseSign1Bytes) throws IOException {
        try {
            var decoded = new CborDecoder(new java.io.ByteArrayInputStream(coseSign1Bytes)).decode();
            if (decoded.isEmpty()) {
                throw new IOException("Failed to decode COSE_Sign1: empty result");
            }
            DataItem cose = decoded.get(0);
            if (cose.hasTag() && cose.getTag().getValue() == Constants.CBOR_TAG_COSE_SIGN1) {
                cose.removeTag();
                ByteArrayOutputStream baos = new ByteArrayOutputStream();
                new CborEncoder(baos).encode(cose);
                return baos.toByteArray();
            }
            return coseSign1Bytes;
        } catch (CborException e) {
            throw new IOException("Failed to normalize COSE_Sign1 tagging", e);
        }
    }

    /**
     * Creates the final IssuerSigned structure combining namespaces and issuerAuth.
     * issuerAuth is always stored as an untagged COSE_Sign1 4-element array.
     */
    public static Map<String, Object> createIssuerSignedStructure(Map<String, Object> processedNamespaces, byte[] signedMSO) throws IOException {
        try {
            byte[] untagged = ensureUntaggedCoseSign1(signedMSO);
            var di = new CborDecoder(new java.io.ByteArrayInputStream(untagged)).decode();
            if (di.isEmpty()) {
                throw new IOException("Failed to decode COSE_Sign1: empty result");
            }
            DataItem cose = di.get(0);
            if (cose.hasTag() && cose.getTag().getValue() == Constants.CBOR_TAG_COSE_SIGN1) {
                cose.removeTag();
            }
            Map<String, Object> out = new HashMap<>();
            out.put(Constants.NAMESPACES, processedNamespaces);
            out.put("issuerAuth", cose);
            return out;
        } catch (CborException e) {
            throw new IOException("Failed to decode COSE_Sign1", e);
        }
    }
}