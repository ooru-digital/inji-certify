package io.mosip.certify.utils;

import co.nstant.in.cbor.CborDecoder;
import co.nstant.in.cbor.model.ByteString;
import co.nstant.in.cbor.model.DataItem;
import co.nstant.in.cbor.model.UnicodeString;
import io.mosip.certify.core.constants.Constants;
import io.mosip.certify.core.constants.VCDM2Constants;
import io.mosip.certify.core.exception.CertifyException;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * ISO/IEC 18013-5 encoding rules the OIDF conformance suite checks on an issued mDL: byte-string
 * elements (Table 5) and the MSO validity bound by the document signer certificate (9.3.1).
 */
class MDocIsoElementEncodingTest {

    private static final String MDL = "org.iso.18013.5.1";
    private static final byte[] JPEG_START = {(byte) 0xFF, (byte) 0xD8, (byte) 0xFF, (byte) 0xE0};

    @Test
    void portraitGivenAsBase64IsEncodedAsByteString() throws Exception {
        DataItem value = encodedElementValue(MDL, "portrait", Base64.getEncoder().encodeToString(JPEG_START));
        assertInstanceOf(ByteString.class, value);
        assertArrayEquals(JPEG_START, ((ByteString) value).getBytes());
    }

    @Test
    void portraitAcceptsBase64UrlAndDataUri() throws Exception {
        String dataUri = "data:image/jpeg;base64," + Base64.getUrlEncoder().withoutPadding().encodeToString(JPEG_START);
        DataItem value = encodedElementValue(MDL, "portrait", dataUri);
        assertArrayEquals(JPEG_START, ((ByteString) value).getBytes());
    }

    @Test
    void biometricTemplateIsEncodedAsByteString() throws Exception {
        DataItem value = encodedElementValue(MDL, "biometric_template_face", Base64.getEncoder().encodeToString(JPEG_START));
        assertInstanceOf(ByteString.class, value);
    }

    @Test
    void textElementsAndOtherNamespacesAreLeftAsText() throws Exception {
        String b64 = Base64.getEncoder().encodeToString(JPEG_START);
        assertInstanceOf(UnicodeString.class, encodedElementValue(MDL, "family_name", b64));
        assertInstanceOf(UnicodeString.class, encodedElementValue("org.example.custom", "portrait", b64));
    }

    @Test
    void portraitThatIsNotBase64IsRejected() {
        assertThrows(CertifyException.class, () -> encodedElementValue(MDL, "portrait", "${portrait}"));
    }

    @Test
    void validUntilAfterCertificateExpiryIsCapped() throws Exception {
        Instant notAfter = Instant.now().plus(100, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS);
        Map<String, Object> mso = msoWithValidUntil(Instant.now().plus(730, ChronoUnit.DAYS));

        MDocProcessor.capValidUntilAtCertificateExpiry(mso, certificateExpiringAt(notAfter));

        assertEquals(notAfter.toString(), validUntilText(mso));
        assertEquals(0, ((Map<?, ?>) ((Map<?, ?>) mso.get(Constants.VALIDITY_INFO))
                .get(VCDM2Constants.VALID_UNTIL)).get(Constants.__CBOR_TAG));
    }

    @Test
    void validUntilWithinCertificateValidityIsKept() throws Exception {
        Instant until = Instant.now().plus(30, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS);
        Map<String, Object> mso = msoWithValidUntil(until);

        MDocProcessor.capValidUntilAtCertificateExpiry(mso,
                certificateExpiringAt(Instant.now().plus(100, ChronoUnit.DAYS)));

        assertEquals(until.toString(), validUntilText(mso));
    }

    @Test
    void validityTimesAreRoundedToTheStartOfTheDay() throws Exception {
        Instant day = Instant.now().truncatedTo(ChronoUnit.DAYS);
        Map<String, Object> mso = msoWithTimes(day.plusSeconds(37_000), day.plusSeconds(37_000),
                day.plus(730, ChronoUnit.DAYS).plusSeconds(37_000));

        // Certificate valid since well before today, so the start of the day is inside its validity.
        MDocProcessor.roundValidityTimesForUnlinkability(mso,
                certificateValidBetween(day.minus(10, ChronoUnit.DAYS), day.plus(1000, ChronoUnit.DAYS)));

        assertEquals(day.toString(), timeText(mso, Constants.SIGNED));
        assertEquals(day.toString(), timeText(mso, VCDM2Constants.VALID_FROM));
        assertEquals(day.plus(730, ChronoUnit.DAYS).toString(), timeText(mso, VCDM2Constants.VALID_UNTIL));
    }

    @Test
    void roundedSignedTimeIsNotMovedBeforeTheCertificateNotBefore() throws Exception {
        Instant day = Instant.now().truncatedTo(ChronoUnit.DAYS);
        Instant notBefore = day.plusSeconds(3_600);
        Map<String, Object> mso = msoWithTimes(day.plusSeconds(37_000), day.plusSeconds(37_000),
                day.plus(30, ChronoUnit.DAYS));

        MDocProcessor.roundValidityTimesForUnlinkability(mso,
                certificateValidBetween(notBefore, day.plus(1000, ChronoUnit.DAYS)));

        assertEquals(notBefore.toString(), timeText(mso, Constants.SIGNED));
        assertEquals(notBefore.toString(), timeText(mso, VCDM2Constants.VALID_FROM));
    }

    /** Runs one element through calculateDigests and returns the elementValue as encoded. */
    private static DataItem encodedElementValue(String namespace, String identifier, String value) throws Exception {
        Map<String, Object> element = new HashMap<>();
        element.put(Constants.DIGEST_ID, 0);
        element.put(Constants.ELEMENT_IDENTIFIER, identifier);
        element.put(Constants.ELEMENT_VALUE, value);
        element.put("random", new byte[16]);
        Map<String, Object> salted = new HashMap<>();
        salted.put(namespace, new ArrayList<>(List.of(element)));

        Map<String, Object> tagged = MDocProcessor.calculateDigests(salted, new HashMap<>());
        ByteString itemBytes = (ByteString) ((List<?>) tagged.get(namespace)).get(0);
        co.nstant.in.cbor.model.Map item = (co.nstant.in.cbor.model.Map)
                new CborDecoder(new ByteArrayInputStream(itemBytes.getBytes())).decode().get(0);
        return item.get(new UnicodeString(Constants.ELEMENT_VALUE));
    }

    private static Map<String, Object> msoWithValidUntil(Instant until) {
        Map<String, Object> tagged = new HashMap<>();
        tagged.put(Constants.__CBOR_TAG, 0);
        tagged.put(Constants.__CBOR_VALUE, until.truncatedTo(ChronoUnit.SECONDS).toString());
        Map<String, Object> validityInfo = new HashMap<>();
        validityInfo.put(VCDM2Constants.VALID_UNTIL, tagged);
        Map<String, Object> mso = new HashMap<>();
        mso.put(Constants.VALIDITY_INFO, validityInfo);
        return mso;
    }

    private static Map<String, Object> msoWithTimes(Instant signed, Instant validFrom, Instant validUntil) {
        Map<String, Object> validityInfo = new HashMap<>();
        validityInfo.put(Constants.SIGNED, tdate(signed));
        validityInfo.put(VCDM2Constants.VALID_FROM, tdate(validFrom));
        validityInfo.put(VCDM2Constants.VALID_UNTIL, tdate(validUntil));
        Map<String, Object> mso = new HashMap<>();
        mso.put(Constants.VALIDITY_INFO, validityInfo);
        return mso;
    }

    private static Map<String, Object> tdate(Instant instant) {
        Map<String, Object> tagged = new HashMap<>();
        tagged.put(Constants.__CBOR_TAG, 0);
        tagged.put(Constants.__CBOR_VALUE, instant.truncatedTo(ChronoUnit.SECONDS).toString());
        return tagged;
    }

    private static String timeText(Map<String, Object> mso, String field) {
        return (String) ((Map<?, ?>) ((Map<?, ?>) mso.get(Constants.VALIDITY_INFO)).get(field)).get(Constants.__CBOR_VALUE);
    }

    private static String validUntilText(Map<String, Object> mso) {
        Map<?, ?> validityInfo = (Map<?, ?>) mso.get(Constants.VALIDITY_INFO);
        return (String) ((Map<?, ?>) validityInfo.get(VCDM2Constants.VALID_UNTIL)).get(Constants.__CBOR_VALUE);
    }

    private static X509Certificate certificateExpiringAt(Instant notAfter) throws Exception {
        return certificateValidBetween(Instant.now().minus(1, ChronoUnit.DAYS), notAfter);
    }

    private static X509Certificate certificateValidBetween(Instant notBefore, Instant notAfter) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        KeyPair keyPair = generator.generateKeyPair();
        X500Name name = new X500Name("CN=DS-test");
        return new JcaX509CertificateConverter().getCertificate(new JcaX509v3CertificateBuilder(
                name, BigInteger.ONE, Date.from(notBefore), Date.from(notAfter),
                name, keyPair.getPublic()).build(new JcaContentSignerBuilder("SHA256withECDSA").build(keyPair.getPrivate())));
    }
}
