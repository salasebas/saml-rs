# Reproduce the ITfoxtec SP metadata

Run these commands from the repository root with Docker. The generator
uses the public test certificates in `tests/fixtures/key`. It writes
unsigned metadata to a temporary directory. ITfoxtec generates a new
descriptor ID each time.

```sh
work=$(mktemp -d)
cat > "$work/Program.cs" <<'CS'
using System.Security.Cryptography.X509Certificates;
using ITfoxtec.Identity.Saml2;
using ITfoxtec.Identity.Saml2.Schemas;
using ITfoxtec.Identity.Saml2.Schemas.Metadata;

var config = new Saml2Configuration { Issuer = "https://sp.example.org" };
var entity = new EntityDescriptor(config, signMetadata: false)
{
    SPSsoDescriptor = new SPSsoDescriptor
    {
        SigningCertificates = [new X509Certificate2("/keys/sp/cert.unencrypted.pkcs8.cer")],
        EncryptionCertificates = [new X509Certificate2("/keys/idp-chain/cert.pem")],
        AssertionConsumerServices = [new AssertionConsumerService
        {
            Binding = ProtocolBindings.HttpPost,
            Location = new Uri("https://sp.example.org/acs")
        }]
    }
};
File.WriteAllText("sp.xml", entity.ToXmlDocument().OuterXml);
CS
docker run --rm -v "$work:/work" -v "$PWD/tests/fixtures/key:/keys:ro" \
  -w /work mcr.microsoft.com/dotnet/sdk:8.0 sh -ec '
    dotnet new console -o gen --no-restore
    cd gen
    dotnet add package ITfoxtec.Identity.Saml2 --version 4.23.1
    cp ../Program.cs .
    dotnet run
    cp sp.xml ..
  '
cat "$work/sp.xml"
cargo test --test metadata_x509data_keys itfoxtec
```

ITfoxtec writes the encryption descriptor first. Each `KeyInfo` contains
a `KeyName` before `X509Data`. The test imports the committed `sp.xml`
and a copy with the two names exchanged. In both cases, saml-rs returns
only the SP certificate for signing and only the certificate from
`idp-chain/cert.pem` for encryption.
