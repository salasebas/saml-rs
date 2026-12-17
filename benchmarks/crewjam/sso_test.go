package crewjam_test

import (
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"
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
	b.Run("redirect", benchmarkRedirect)
	b.Run("parse", benchmarkParse)
	b.Run("post", benchmarkPost)
	if directory := os.Getenv("SAML_BENCH_CORPUS"); directory != "" {
		b.Run("finish", func(b *testing.B) { benchmarkFinish(b, directory) })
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

func benchmarkParse(b *testing.B) {
	for _, tc := range responses {
		b.Run(tc.name, func(b *testing.B) {
			data := fixture(b, tc.file)
			parse := func() *saml.Response {
				var response saml.Response
				if err := xml.Unmarshal(data, &response); err != nil {
					b.Fatal(err)
				}
				return &response
			}
			checkSignatures(b, parse(), tc.signedAssertion)
			for b.Loop() {
				parse()
			}
		})
	}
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

func benchmarkFinish(b *testing.B, directory string) {
	for _, tc := range []struct {
		name   string
		groups int
	}{
		{"rsa", 0}, {"two-signatures", 0}, {"groups-100", 100}, {"groups-500", 500},
		{"encrypted-assertion", 0},
	} {
		b.Run(tc.name, func(b *testing.B) {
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
	sp.Clock = dsig.NewFakeClockAt(time.Date(2026, 12, 17, 0, 4, 40, 0, time.UTC))
	fields := url.Values{"SAMLResponse": {body}}
	req := httptest.NewRequest(http.MethodPost, sp.AcsURL.String(), strings.NewReader(fields.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := req.ParseForm(); err != nil {
		b.Fatal(err)
	}
	receive := func() *saml.Assertion {
		cache := samlsp.NewMemoryReplayCache(1)
		cache.Clock = sp.Clock
		sp.ReplayCache = cache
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
	if _, err := sp.ParseResponse(req, ids); !errors.Is(err, saml.ErrAssertionReplayed) {
		b.Fatalf("expected a replay refusal, got %v", err)
	}
	for b.Loop() {
		receive()
	}
}
