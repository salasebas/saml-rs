package benchmarks;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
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
import org.opensaml.saml.saml2.metadata.EntityDescriptor;
import org.opensaml.saml.security.impl.SAMLSignatureProfileValidator;
import org.opensaml.security.credential.UsageType;
import org.opensaml.security.x509.BasicX509Credential;
import org.opensaml.xmlsec.keyinfo.KeyInfoSupport;
import org.opensaml.xmlsec.signature.Signature;
import org.opensaml.xmlsec.signature.support.SignatureException;
import org.opensaml.xmlsec.signature.support.SignatureValidator;

@State(Scope.Benchmark)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Fork(3)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class OpenSaml {
    private ParserPool parserPool;
    private SAMLSignatureProfileValidator profile;
    private BasicX509Credential idpCredential;
    private byte[] idp, sp, response, both;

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

    private XMLObject parse(byte[] xml) throws Exception {
        return XMLObjectSupport.unmarshallFromInputStream(parserPool, new ByteArrayInputStream(xml));
    }

    private void verify(Signature signature) throws SignatureException {
        profile.validate(signature);
        SignatureValidator.validate(signature, idpCredential);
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
        var parsed = parseOneSignature();
        verify(parsed.getSignature());
        return parsed;
    }

    @Benchmark
    public Response parseAndVerifyTwoSignatures() throws Exception {
        var parsed = parseTwoSignatures();
        verify(parsed.getSignature());
        verify(parsed.getAssertions().get(0).getSignature());
        return parsed;
    }
}
