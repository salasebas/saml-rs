package crewjam_test

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"
	"github.com/crewjam/saml/xmlenc"
	"github.com/russellhaering/goxmldsig"
)

const (
	fixtures = "../../tests/fixtures/interop/simplesamlphp-2.5.2/"
	idpID    = "urn:example:simplesamlphp"
	ssoURL   = "http://127.0.0.1:8499/module.php/saml/idp/singleSignOnService"
)

func fixture(b *testing.B, name string) []byte {
	b.Helper()
	data, err := os.ReadFile(fixtures + name)
	if err != nil {
		b.Fatal(err)
	}
	return data
}

func serviceProvider(b *testing.B) *saml.ServiceProvider {
	b.Helper()
	idp, err := samlsp.ParseMetadata(fixture(b, "idp.xml"))
	if err != nil {
		b.Fatal(err)
	}
	return &saml.ServiceProvider{
		EntityID:    "http://localhost:3499/saml/metadata",
		AcsURL:      url.URL{Scheme: "http", Host: "localhost:3499", Path: "/saml/acs"},
		IDPMetadata: idp,
	}
}

func BenchmarkSSO(b *testing.B) {
	b.Run("metadata", benchmarkMetadata)
	benchmarkComponents(b)
	benchmarkRequests(b)
	b.Run("reject", benchmarkReject)
	for _, tc := range responses {
		benchmarkXML(b, tc.name, fixture(b, tc.file), serviceProvider(b).IDPMetadata, tc.signedAssertion, 0)
	}
	b.Run("redirect", benchmarkRedirect)

	b.Run("post", benchmarkPost)
	if directory := os.Getenv("SAML_BENCH_CORPUS"); directory != "" {
		benchmarkCorpus(b, directory)
	}
}

func benchmarkMetadata(b *testing.B) {
	for _, tc := range []struct{ role, file, entityID string }{
		{"idp", "idp.xml", idpID},
		{"sp", "sp-metadata.xml", "https://sp.example.test/saml2"},
	} {
		b.Run(tc.role, func(b *testing.B) {
			data := fixture(b, tc.file)
			entity, err := samlsp.ParseMetadata(data)
			if err != nil {
				b.Fatal(err)
			}
			if entity.EntityID != tc.entityID {
				b.Fatalf("got entity ID %q, want %q", entity.EntityID, tc.entityID)
			}
			if (tc.role == "idp" && len(entity.IDPSSODescriptors) != 1) ||
				(tc.role == "sp" && len(entity.SPSSODescriptors) != 1) {
				b.Fatalf("expected one %s descriptor", tc.role)
			}
			for b.Loop() {
				if _, err := samlsp.ParseMetadata(data); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func benchmarkRedirect(b *testing.B) {
	for _, tc := range []struct{ name, method string }{
		{"unsigned", ""},
		{"signed", dsig.RSASHA256SignatureMethod},
	} {
		b.Run(tc.name, func(b *testing.B) {
			sp := serviceProvider(b)
			if tc.method != "" {
				configureKey(b, sp)
				sp.SignatureMethod = tc.method
			}
			redirect := func() string {
				u, err := sp.MakeRedirectAuthenticationRequest("")
				if err != nil {
					b.Fatal(err)
				}
				return u.String()
			}
			dest, raw, _ := strings.Cut(redirect(), "?")
			params, err := url.ParseQuery(raw)
			if err != nil {
				b.Fatal(err)
			}
			if dest != ssoURL || params.Get("SAMLRequest") == "" {
				b.Fatal("expected an AuthnRequest at the IdP SSO endpoint")
			}
			if params.Get("SigAlg") != tc.method || params.Has("Signature") != (tc.method != "") {
				b.Fatal("unexpected redirect signature parameters")
			}
			if tc.method != "" {
				signed, _, _ := strings.Cut(raw, "&Signature=")
				signature, err := base64.StdEncoding.DecodeString(params.Get("Signature"))
				if err != nil {
					b.Fatal(err)
				}
				if err := sp.Certificate.CheckSignature(x509.SHA256WithRSA, []byte(signed), signature); err != nil {
					b.Fatal(err)
				}
			}
			for b.Loop() {
				redirect()
			}
		})
	}
}

func configureKey(b *testing.B, sp *saml.ServiceProvider) {
	b.Helper()
	key, err := tls.LoadX509KeyPair(fixtures+"sp-signing-cert.pem", fixtures+"sp-signing-key.pem")
	if err != nil {
		b.Fatal(err)
	}
	sp.Key = key.PrivateKey.(crypto.Signer)
	sp.Certificate = key.Leaf
}

var responses = []struct {
	name, file      string
	signedAssertion bool
}{
	{"signatures-1", "response.xml", false},
	{"signatures-2", "both.xml", true},
}

func benchmarkXML(b *testing.B, name string, data []byte, idp *saml.EntityDescriptor, signedAssertion bool, groups int) {
	b.Run("parse/"+name, func(b *testing.B) {
		parse := func() *saml.Response {
			var response saml.Response
			if err := xml.Unmarshal(data, &response); err != nil {
				b.Fatal(err)
			}
			return &response
		}
		response := parse()
		checkSignatures(b, response, signedAssertion)
		checkGroups(b, response.Assertion, groups)
		for b.Loop() {
			parse()
		}
	})
	b.Run("verify/"+name, func(b *testing.B) { benchmarkVerify(b, data, idp, signedAssertion) })
}

func checkSignatures(b *testing.B, response *saml.Response, signedAssertion bool) {
	b.Helper()
	if response.Signature == nil || response.Assertion == nil || (response.Assertion.Signature != nil) != signedAssertion {
		b.Fatal("unexpected XML signatures")
	}
}

func benchmarkPost(b *testing.B) {
	for _, tc := range responses {
		b.Run(tc.name, func(b *testing.B) {
			sp := serviceProvider(b)
			sp.AllowIDPInitiated = true
			data := fixture(b, tc.file)
			var response saml.Response
			if err := xml.Unmarshal(data, &response); err != nil {
				b.Fatal(err)
			}
			checkSignatures(b, &response, tc.signedAssertion)
			benchmarkReceive(b, sp, base64.StdEncoding.EncodeToString(data), nil, 0)
		})
	}
}

func benchmarkCorpus(b *testing.B, directory string) {
	b.Run("metadata/aggregate-1000", func(b *testing.B) {
		data, err := os.ReadFile(filepath.Join(directory, "aggregate-1000.xml"))
		if err != nil {
			b.Fatal(err)
		}
		parse := func() *saml.EntitiesDescriptor {
			var aggregate saml.EntitiesDescriptor
			if err := xml.Unmarshal(data, &aggregate); err != nil {
				b.Fatal(err)
			}
			return &aggregate
		}
		if entities := parse().EntityDescriptors; len(entities) != 1000 || entities[999].EntityID != "https://idp-999.example" {
			b.Fatal("unexpected metadata aggregate")
		}
		for b.Loop() {
			parse()
		}
	})
	for _, tc := range []struct {
		name   string
		groups int
	}{
		{"rsa", 0}, {"two-signatures", 0}, {"groups-100", 100}, {"groups-500", 500},
		{"encrypted-assertion", 0},
	} {
		data, err := os.ReadFile(filepath.Join(directory, tc.name+".json"))
		if err != nil {
			b.Fatal(err)
		}
		var corpus struct{ IDPMetadata, RequestID, SAMLResponse string }
		if err := json.Unmarshal(data, &corpus); err != nil {
			b.Fatal(err)
		}
		issuer, err := samlsp.ParseMetadata([]byte(corpus.IDPMetadata))
		if err != nil {
			b.Fatal(err)
		}
		if tc.name == "rsa" || tc.groups > 0 {
			xmlData, err := os.ReadFile(filepath.Join(directory, tc.name+".xml"))
			if err != nil {
				b.Fatal(err)
			}
			if base64.StdEncoding.EncodeToString(xmlData) != corpus.SAMLResponse {
				b.Fatal("XML and POST inputs differ")
			}
			benchmarkXML(b, tc.name, xmlData, issuer, false, tc.groups)
		}
		b.Run("finish/"+tc.name, func(b *testing.B) {
			sp := &saml.ServiceProvider{
				EntityID:    "https://sp.example/metadata",
				AcsURL:      url.URL{Scheme: "https", Host: "sp.example", Path: "/acs"},
				IDPMetadata: issuer,
			}
			configureKey(b, sp)
			benchmarkReceive(b, sp, corpus.SAMLResponse, []string{corpus.RequestID}, tc.groups)
		})
	}
}

func benchmarkReceive(b *testing.B, sp *saml.ServiceProvider, body string, ids []string, groups int) {
	sp.Clock = fixtureClock()
	fields := url.Values{"SAMLResponse": {body}}
	req := httptest.NewRequest(http.MethodPost, sp.AcsURL.String(), strings.NewReader(fields.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := req.ParseForm(); err != nil {
		b.Fatal(err)
	}
	receive := func() *saml.Assertion {
		resetCache(sp)
		assertion, err := sp.ParseResponse(req, ids)
		if err != nil {
			b.Fatalf("parse response: %v (%v)", err, errors.Unwrap(err))
		}
		return assertion
	}
	assertion := receive()
	if assertion.Subject == nil || assertion.Subject.NameID == nil || assertion.Subject.NameID.Value != "alice@example.com" {
		b.Fatal("expected an assertion for alice@example.com")
	}
	checkGroups(b, assertion, groups)
	if _, err := sp.ParseResponse(req, ids); !errors.Is(err, saml.ErrAssertionReplayed) {
		b.Fatalf("expected a replay refusal, got %v", err)
	}
	for b.Loop() {
		receive()
	}
}

func checkGroups(b *testing.B, assertion *saml.Assertion, groups int) {
	b.Helper()
	var values int
	for _, statement := range assertion.AttributeStatements {
		for _, attribute := range statement.Attributes {
			if attribute.Name == "groups" {
				values += len(attribute.Values)
			}
		}
	}
	if values != groups {
		b.Fatalf("got %d group values, want %d", values, groups)
	}
}

func benchmarkReject(b *testing.B) {
	data := fixture(b, "response.xml")
	valid := base64.StdEncoding.EncodeToString(data)
	_, signature, ok := bytes.Cut(data, []byte("<ds:SignatureValue>"))
	if !ok || len(signature) == 0 {
		b.Fatal("missing signature")
	}
	if signature[0] == 'A' {
		signature[0] = 'B'
	} else {
		signature[0] = 'A'
	}
	for _, tc := range []struct {
		name, body string
		want       error
	}{
		{"replay", valid, saml.ErrAssertionReplayed},
		{"signature", base64.StdEncoding.EncodeToString(data), saml.ErrInvalidSignature},
		{"base64", "!", saml.ErrMalformedMessage},
	} {
		b.Run(tc.name, func(b *testing.B) {
			sp := serviceProvider(b)
			sp.AllowIDPInitiated = true
			sp.Clock = fixtureClock()
			req := httptest.NewRequest(http.MethodPost, sp.AcsURL.String(), nil)
			req.PostForm = url.Values{"SAMLResponse": {tc.body}}
			if tc.want == saml.ErrAssertionReplayed {
				resetCache(sp)
				if _, err := sp.ParseResponse(req, nil); err != nil {
					b.Fatal(err)
				}
			}
			reject := func() error {
				if tc.want != saml.ErrAssertionReplayed {
					resetCache(sp)
				}
				_, err := sp.ParseResponse(req, nil)
				return err
			}
			if err := reject(); !errors.Is(err, tc.want) {
				b.Fatalf("expected %v, got %v (%v)", tc.want, err, errors.Unwrap(err))
			}
			for b.Loop() {
				reject()
			}
		})
	}
}

func fixtureClock() *dsig.Clock {
	return dsig.NewFakeClockAt(time.Date(2026, 12, 17, 0, 4, 40, 0, time.UTC))
}

func resetCache(sp *saml.ServiceProvider) {
	cache := samlsp.NewMemoryReplayCache(1)
	cache.Clock = sp.Clock
	sp.ReplayCache = cache
}

func benchmarkComponents(b *testing.B) {
	response := fixture(b, "response.xml")
	encoded := base64.StdEncoding.EncodeToString(response)
	b.Run("binding/base64", func(b *testing.B) {
		if got, err := base64.StdEncoding.DecodeString(encoded); err != nil || !bytes.Equal(got, response) {
			b.Fatalf("base64 round trip failed: %v", err)
		}
		for b.Loop() {
			base64.StdEncoding.DecodeString(encoded)
		}
	})
	request := fixture(b, "../../misc/request.xml")
	compress := func() []byte {
		var buf bytes.Buffer
		w, err := flate.NewWriter(&buf, flate.BestCompression)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := w.Write(request); err != nil {
			b.Fatal(err)
		}
		if err := w.Close(); err != nil {
			b.Fatal(err)
		}
		return buf.Bytes()
	}
	compressed := compress()
	inflate := func() []byte {
		r := flate.NewReader(bytes.NewReader(compressed))
		defer r.Close()
		plain, err := io.ReadAll(r)
		if err != nil {
			b.Fatal(err)
		}
		return plain
	}
	if !bytes.Equal(inflate(), request) {
		b.Fatal("deflate round trip failed")
	}
	b.Run("binding/deflate", func(b *testing.B) {
		for b.Loop() {
			compress()
		}
	})
	b.Run("binding/inflate", func(b *testing.B) {
		for b.Loop() {
			inflate()
		}
	})

	keyPEM := fixture(b, "sp-signing-key.pem")
	certPEM := fixture(b, "sp-signing-cert.pem")
	loadKey := func() crypto.Signer {
		block, _ := pem.Decode(keyPEM)
		if block == nil {
			b.Fatal("missing private key")
		}
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			b.Fatal(err)
		}
		return key.(crypto.Signer)
	}
	loadCert := func() *x509.Certificate {
		block, _ := pem.Decode(certPEM)
		if block == nil {
			b.Fatal("missing certificate")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			b.Fatal(err)
		}
		return cert
	}
	key, cert := loadKey(), loadCert()
	benchmarkEncryption(b, key, cert, response)
	signer, err := dsig.NewSigningContext(key, [][]byte{cert.Raw})
	if err != nil {
		b.Fatal(err)
	}
	if err := signer.SetSignatureMethod(dsig.RSASHA256SignatureMethod); err != nil {
		b.Fatal(err)
	}
	query := "SAMLRequest=" + url.QueryEscape(base64.StdEncoding.EncodeToString(compressed)) + "&SigAlg=" + url.QueryEscape(dsig.RSASHA256SignatureMethod)
	sign := func() string {
		raw, err := signer.SignString(query)
		if err != nil {
			b.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(raw)
	}
	signature := sign()
	verify := func() {
		raw, err := base64.StdEncoding.DecodeString(signature)
		if err != nil {
			b.Fatal(err)
		}
		if err := cert.CheckSignature(x509.SHA256WithRSA, []byte(query), raw); err != nil {
			b.Fatal(err)
		}
	}
	verify()
	b.Run("keys/private", func(b *testing.B) {
		for b.Loop() {
			loadKey()
		}
	})
	b.Run("keys/cert", func(b *testing.B) {
		for b.Loop() {
			loadCert()
		}
	})
	b.Run("crypto/sign", func(b *testing.B) {
		for b.Loop() {
			sign()
		}
	})
	b.Run("crypto/verify", func(b *testing.B) {
		for b.Loop() {
			verify()
		}
	})
}

func benchmarkVerify(b *testing.B, data []byte, idp *saml.EntityDescriptor, signedAssertion bool) {
	raw := idp.IDPSSODescriptors[0].KeyDescriptors[0].KeyInfo.X509Data.X509Certificates[0].Data
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(raw), ""))
	if err != nil {
		b.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		b.Fatal(err)
	}
	ctx := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}})
	ctx.Clock = fixtureClock()
	ctx.IdAttribute = "ID"
	verify := func() *etree.Element {
		doc := etree.NewDocument()
		if err := doc.ReadFromBytes(data); err != nil {
			b.Fatal(err)
		}
		response, err := ctx.Validate(doc.Root())
		if err != nil {
			b.Fatal(err)
		}
		assertion := response.SelectElement("Assertion")
		if signedAssertion {
			assertion, err = ctx.Validate(assertion)
			if err != nil {
				b.Fatal(err)
			}
		}
		return assertion
	}
	if el := verify(); el == nil || el.SelectAttrValue("ID", "") == "" {
		b.Fatal("missing verified assertion")
	}
	for b.Loop() {
		verify()
	}
}

type registeredSP struct{ metadata *saml.EntityDescriptor }

func (sp registeredSP) GetServiceProvider(_ *http.Request, id string) (*saml.EntityDescriptor, error) {
	if id != sp.metadata.EntityID {
		return nil, os.ErrNotExist
	}
	return sp.metadata, nil
}

func benchmarkRequests(b *testing.B) {
	for _, name := range []string{"unsigned", "signed"} {
		sp := serviceProvider(b)
		signed := name == "signed"
		if signed {
			configureKey(b, sp)
			sp.SignatureMethod = dsig.RSASHA256SignatureMethod
		}
		dest, err := url.Parse(ssoURL)
		if err != nil {
			b.Fatal(err)
		}
		idp := &saml.IdentityProvider{SSOURL: *dest, ServiceProviderProvider: registeredSP{sp.Metadata()}, WantAuthnRequestsSigned: signed}
		post := func() string {
			req, err := sp.MakeAuthenticationRequest(ssoURL, saml.HTTPPostBinding, saml.HTTPPostBinding)
			if err != nil {
				b.Fatal(err)
			}
			doc := etree.NewDocument()
			doc.SetRoot(req.Element())
			return base64.StdEncoding.EncodeToString(writeXML(b, doc))
		}
		posted := httptest.NewRequest(http.MethodPost, ssoURL, nil)
		posted.PostForm = url.Values{"SAMLRequest": {post()}}
		redirect, err := sp.MakeRedirectAuthenticationRequest("")
		if err != nil {
			b.Fatal(err)
		}
		redirected := httptest.NewRequest(http.MethodGet, redirect.String(), nil)
		for binding, request := range map[string]*http.Request{"post": posted, "redirect": redirected} {
			receive := func() *saml.IdpAuthnRequest {
				req, err := saml.NewIdpAuthnRequest(idp, request)
				if err != nil {
					b.Fatal(err)
				}
				if err := req.Validate(); err != nil {
					b.Fatal(err)
				}
				return req
			}
			req := receive()
			if req.Request.ID == "" || req.ACSEndpoint.Location != sp.AcsURL.String() || req.Request.Issuer.Value != sp.EntityID {
				b.Fatal("unexpected request")
			}
			if binding == "post" {
				var original saml.AuthnRequest
				if err := xml.Unmarshal(req.RequestBuffer, &original); err != nil {
					b.Fatal(err)
				}
				if (original.Signature != nil) != signed {
					b.Fatal("unexpected POST signature")
				}
				b.Run("request/post-"+name, func(b *testing.B) {
					for b.Loop() {
						post()
					}
				})
			}
			b.Run("receive/"+binding+"-"+name, func(b *testing.B) {
				for b.Loop() {
					receive()
				}
			})
		}
	}
}

func writeXML(b *testing.B, doc *etree.Document) []byte {
	data, err := doc.WriteToBytes()
	if err != nil {
		b.Fatal(err)
	}
	return data
}

func benchmarkEncryption(b *testing.B, key crypto.Signer, cert *x509.Certificate, response []byte) {
	cipher := xmlenc.OAEP()
	cipher.BlockCipher = xmlenc.AES256GCM
	cipher.DigestMethod = xmlenc.SHA1
	parse := func(data []byte) *etree.Document {
		doc := etree.NewDocument()
		if err := doc.ReadFromBytes(data); err != nil {
			b.Fatal(err)
		}
		return doc
	}
	encrypt := func() []byte {
		doc := parse(response)
		assertion := doc.Root().SelectElement("Assertion")
		plain := etree.NewDocument()
		plain.SetRoot(assertion)
		plain.Root().CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
		data, err := cipher.Encrypt(cert, writeXML(b, plain), nil)
		if err != nil {
			b.Fatal(err)
		}
		doc.Root().CreateElement("saml:EncryptedAssertion").AddChild(data)
		return writeXML(b, doc)
	}
	encrypted := encrypt()
	decrypt := func() []byte {
		doc := parse(encrypted)
		wrapper := doc.Root().SelectElement("EncryptedAssertion")
		raw, err := xmlenc.Decrypt(key, wrapper.SelectElement("EncryptedData"))
		if err != nil {
			b.Fatal(err)
		}
		doc.Root().RemoveChild(wrapper)
		doc.Root().AddChild(parse(raw).Root())
		return writeXML(b, doc)
	}
	if got := parse(decrypt()).Root().FindElement("./Assertion/Subject/NameID"); got == nil || got.Text() != "alice@example.com" {
		b.Fatal("assertion round trip failed")
	}
	b.Run("crypto/encrypt", func(b *testing.B) {
		for b.Loop() {
			encrypt()
		}
	})
	b.Run("crypto/decrypt", func(b *testing.B) {
		for b.Loop() {
			decrypt()
		}
	})
}
