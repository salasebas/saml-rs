gem "ruby-saml", "1.18.1"
require "onelogin/ruby-saml"

Dir.chdir("tests/fixtures/interop/ruby-saml-1.18.1")
settings = OneLogin::RubySaml::Settings.new
settings.sp_entity_id = "https://sp.example.com/metadata"
settings.idp_slo_service_url = "https://idp.example.com/slo/post"
settings.idp_slo_service_binding = :post
settings.compress_request = false
settings.compress_response = false
settings.name_identifier_value = "alice@example.com"
settings.sessionindex = "_ruby_session"
settings.certificate = File.read("../../key/sp/cert.unencrypted.pkcs8.cer")
settings.private_key = File.read("../../key/sp/privkey.unencrypted.pkcs8.pem")
settings.security.merge!(
  logout_requests_signed: true,
  logout_responses_signed: true,
  signature_method: XMLSecurity::Document::RSA_SHA256,
  digest_method: XMLSecurity::Document::SHA256
)

request = OneLogin::RubySaml::Logoutrequest.new.create_params(settings)
response = OneLogin::RubySaml::SloLogoutresponse.new.create_params(settings, "_idp_logout")
File.write("request.b64", request.fetch("SAMLRequest"))
File.write("response.b64", response.fetch("SAMLResponse"))
File.write("issued.txt", "#{Time.now.to_i}\n")
