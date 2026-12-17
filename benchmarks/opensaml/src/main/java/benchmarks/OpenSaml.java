package benchmarks;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
import net.shibboleth.shared.codec.Base64Support;
import net.shibboleth.shared.io.NoWrapAutoEndDeflaterOutputStream;
import net.shibboleth.shared.io.NoWrapAutoEndInflaterInputStream;
import net.shibboleth.shared.xml.ParserPool;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.Warmup;
import org.opensaml.core.config.InitializationService;
import org.opensaml.core.xml.XMLObject;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.core.xml.util.XMLObjectSupport;
import org.opensaml.saml.common.xml.SAMLConstants;
import org.opensaml.saml.saml2.core.Response;
import org.opensaml.saml.saml2.metadata.EntitiesDescriptor;
import org.opensaml.saml.saml2.metadata.EntityDescriptor;
import org.opensaml.saml.security.impl.SAMLSignatureProfileValidator;
import org.opensaml.security.credential.UsageType;
import org.opensaml.security.crypto.KeySupport;
import org.opensaml.security.x509.BasicX509Credential;
import org.opensaml.security.x509.X509Support;
import org.opensaml.xmlsec.crypto.XMLSigningUtil;
import org.opensaml.xmlsec.keyinfo.KeyInfoSupport;
import org.opensaml.xmlsec.signature.Signature;
import org.opensaml.xmlsec.signature.support.SignatureConstants;
import org.opensaml.xmlsec.signature.support.SignatureException;
import org.opensaml.xmlsec.signature.support.SignatureValidator;

@State(Scope.Benchmark)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Fork(3)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class OpenSaml {
    private static final String RSA_SHA256 = SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256;
    private ParserPool parserPool;
    private SAMLSignatureProfileValidator profile;
    private BasicX509Credential idpCredential, generatedIssuer, queryCredential;
    private byte[] idp, sp, response, both;
    private byte[] rsa, groups100, groups500, aggregate;
    private byte[] request, compressed, query, keyPem, certPem;
    private String encodedResponse, querySignature;

    @Setup
    public void setup() throws Exception {
        InitializationService.initialize();
        parserPool = Objects.requireNonNull(XMLObjectProviderRegistrySupport.getParserPool());
        profile = new SAMLSignatureProfileValidator();
        idp = fixture("idp.xml");
        sp = fixture("sp-metadata.xml");
        response = fixture("response.xml");
        both = fixture("both.xml");

        var issuer = metadataIdp();
        if (!"urn:example:simplesamlphp".equals(issuer.getEntityID())
                || metadataSp().getSPSSODescriptor(SAMLConstants.SAML20P_NS) == null) {
            throw new IllegalStateException("Unexpected metadata fixtures");
        }
        var signingKey = issuer.getIDPSSODescriptor(SAMLConstants.SAML20P_NS).getKeyDescriptors()
                .stream().filter(key -> key.getUse() == UsageType.SIGNING).findFirst().orElseThrow();
        idpCredential = new BasicX509Credential(KeyInfoSupport.getCertificates(signingKey.getKeyInfo()).get(0));
        checkFixture(parseAndVerifyOneSignature(), 1);
        checkFixture(parseAndVerifyTwoSignatures(), 2);

        var corpus = Path.of(Objects.requireNonNull(System.getenv("SAML_BENCH_CORPUS"), "SAML_BENCH_CORPUS"));
        rsa = Files.readAllBytes(corpus.resolve("rsa.xml"));
        groups100 = Files.readAllBytes(corpus.resolve("groups-100.xml"));
        groups500 = Files.readAllBytes(corpus.resolve("groups-500.xml"));
        aggregate = Files.readAllBytes(corpus.resolve("aggregate-1000.xml"));
        generatedIssuer = new BasicX509Credential(X509Support.decodeCertificate(fixture("sp-cert.pem")));
        checkGroups(parseAndVerifyRsa(), 0);
        checkGroups(parseAndVerifyGroups100(), 100);
        checkGroups(parseAndVerifyGroups500(), 500);
        if (metadataAggregate().getEntityDescriptors().size() != 1000) {
            throw new IllegalStateException("Expected 1000 entities");
        }

        request = fixture("request.xml");
        compressed = deflate();
        encodedResponse = Base64Support.encode(response, false);
        if (!Arrays.equals(inflate(), request) || !Arrays.equals(decodeBase64(), response)) {
            throw new IllegalStateException("Binding codec round trip failed");
        }
        keyPem = fixture("sp-signing-key.pem");
        certPem = fixture("sp-signing-cert.pem");
        queryCredential = new BasicX509Credential(loadCertificate(), loadPrivateKey());
        query = ("SAMLRequest=" + URLEncoder.encode(Base64Support.encode(compressed, false), StandardCharsets.UTF_8)
                + "&SigAlg=" + URLEncoder.encode(RSA_SHA256, StandardCharsets.UTF_8)).getBytes(StandardCharsets.UTF_8);
        querySignature = signQuery();
        if (!verifyQuery()) {
            throw new IllegalStateException("Redirect query signature did not verify");
        }
    }

    private static byte[] fixture(String name) throws IOException {
        try (var stream = OpenSaml.class.getResourceAsStream("/" + name)) {
            return Objects.requireNonNull(stream, name).readAllBytes();
        }
    }

    private static void checkFixture(Response response, int signatures) {
        if (!response.isSigned() || response.getAssertions().size() != 1) {
            throw new IllegalStateException("Expected a signed Response with one Assertion");
        }
        var assertion = response.getAssertions().get(0);
        if (assertion.isSigned() != (signatures == 2)
                || !"alice@example.com".equals(assertion.getSubject().getNameID().getValue())) {
            throw new IllegalStateException("Unexpected Assertion for " + signatures + " signatures");
        }
    }

    private static void checkGroups(Response response, int expected) {
        checkFixture(response, 1);
        int count = response.getAssertions().get(0).getAttributeStatements().stream()
                .flatMap(statement -> statement.getAttributes().stream())
                .filter(attribute -> "groups".equals(attribute.getName()))
                .mapToInt(attribute -> attribute.getAttributeValues().size()).sum();
        if (count != expected) {
            throw new IllegalStateException("Expected " + expected + " groups, got " + count);
        }
    }

    private XMLObject parse(byte[] xml) throws Exception {
        return XMLObjectSupport.unmarshallFromInputStream(parserPool, new ByteArrayInputStream(xml));
    }

    private void verify(Signature signature, BasicX509Credential credential) throws SignatureException {
        profile.validate(signature);
        SignatureValidator.validate(signature, credential);
    }

    @Benchmark
    public EntityDescriptor metadataIdp() throws Exception {
        return (EntityDescriptor) parse(idp);
    }

    @Benchmark
    public EntityDescriptor metadataSp() throws Exception {
        return (EntityDescriptor) parse(sp);
    }

    @Benchmark
    public Response parseOneSignature() throws Exception {
        return (Response) parse(response);
    }

    @Benchmark
    public Response parseTwoSignatures() throws Exception {
        return (Response) parse(both);
    }

    @Benchmark
    public Response parseAndVerifyOneSignature() throws Exception {
        return verifyResponse(parseOneSignature(), idpCredential);
    }

    @Benchmark
    public Response parseAndVerifyTwoSignatures() throws Exception {
        var parsed = verifyResponse(parseTwoSignatures(), idpCredential);
        verify(parsed.getAssertions().get(0).getSignature(), idpCredential);
        return parsed;
    }

    private Response verifyResponse(Response parsed, BasicX509Credential credential) throws SignatureException {
        verify(parsed.getSignature(), credential);
        return parsed;
    }

    @Benchmark
    public EntitiesDescriptor metadataAggregate() throws Exception {
        return (EntitiesDescriptor) parse(aggregate);
    }

    @Benchmark
    public Response parseRsa() throws Exception {
        return (Response) parse(rsa);
    }

    @Benchmark
    public Response parseGroups100() throws Exception {
        return (Response) parse(groups100);
    }

    @Benchmark
    public Response parseGroups500() throws Exception {
        return (Response) parse(groups500);
    }

    @Benchmark
    public Response parseAndVerifyRsa() throws Exception {
        return verifyResponse(parseRsa(), generatedIssuer);
    }

    @Benchmark
    public Response parseAndVerifyGroups100() throws Exception {
        return verifyResponse(parseGroups100(), generatedIssuer);
    }

    @Benchmark
    public Response parseAndVerifyGroups500() throws Exception {
        return verifyResponse(parseGroups500(), generatedIssuer);
    }

    @Benchmark
    public byte[] decodeBase64() throws Exception {
        return Base64Support.decode(encodedResponse);
    }

    @Benchmark
    public byte[] deflate() throws IOException {
        var output = new ByteArrayOutputStream();
        try (var stream = new NoWrapAutoEndDeflaterOutputStream(output, 8)) {
            stream.write(request);
            stream.finish();
        }
        return output.toByteArray();
    }

    @Benchmark
    public byte[] inflate() throws IOException {
        try (var stream = new NoWrapAutoEndInflaterInputStream(new ByteArrayInputStream(compressed))) {
            return stream.readAllBytes();
        }
    }

    @Benchmark
    public PrivateKey loadPrivateKey() throws Exception {
        return KeySupport.decodePrivateKey(keyPem, null);
    }

    @Benchmark
    public X509Certificate loadCertificate() throws Exception {
        return X509Support.decodeCertificate(certPem);
    }

    @Benchmark
    public String signQuery() throws Exception {
        return Base64Support.encode(XMLSigningUtil.signWithURI(queryCredential, RSA_SHA256, query), false);
    }

    @Benchmark
    public boolean verifyQuery() throws Exception {
        return XMLSigningUtil.verifyWithURI(queryCredential, RSA_SHA256, Base64Support.decode(querySignature), query);
    }
}
