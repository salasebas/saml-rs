gem "ruby-saml", "1.18.1"
gem "webrick", "1.9.2"
require "onelogin/ruby-saml"
require "webrick"
require "securerandom"

base = "http://127.0.0.1:3100"
saml = OneLogin::RubySaml
metadata = ARGV == ["metadata"]
settings = if metadata
  saml::Settings.new
else
  saml::IdpMetadataParser.new.parse_remote("http://127.0.0.1:3101/metadata")
end
settings.sp_entity_id = "#{base}/metadata"
settings.assertion_consumer_service_url = "#{base}/acs"
keys = File.expand_path("../../tests/fixtures/key/sp", __dir__)
settings.certificate = File.read("#{keys}/cert.unencrypted.pkcs8.cer")
settings.private_key = File.read("#{keys}/privkey.unencrypted.pkcs8.pem")
settings.security.merge!(authn_requests_signed: true, want_assertions_signed: true,
                         signature_method: XMLSecurity::Document::RSA_SHA256)
if metadata
  puts saml::Metadata.new.generate(settings)
  exit
end

server = WEBrick::HTTPServer.new(BindAddress: "127.0.0.1", Port: 3100)
pending = {}
server.mount_proc "/login" do |req, res|
  request = saml::Authrequest.new
  token = SecureRandom.hex(16)
  url = request.create(settings, RelayState: token)
  pending.replace(token => request.uuid)
  res["Set-Cookie"] = "demo=#{token}; Path=/acs; HttpOnly; SameSite=Strict"
  res["Cache-Control"] = "no-cache, no-store"
  res["Pragma"] = "no-cache"
  res.set_redirect(WEBrick::HTTPStatus::Found, url)
end

server.mount_proc "/acs" do |req, res|
  raise WEBrick::HTTPStatus::MethodNotAllowed unless req.request_method == "POST"
  token = req.cookies.find { |cookie| cookie.name == "demo" }&.value
  raise WEBrick::HTTPStatus::BadRequest unless token && token == req.query["RelayState"]
  encoded = req.query["SAMLResponse"]
  raise WEBrick::HTTPStatus::BadRequest if encoded.to_s.empty?
  id = pending.delete(token)
  raise WEBrick::HTTPStatus::BadRequest unless id
  response = saml::Response.new(encoded, settings: settings, matches_request_id: id)
  res["Content-Type"] = "text/plain; charset=utf-8"
  res["Cache-Control"] = "no-store"
  if response.is_valid?
    res.body = "Signed in as #{response.name_id}\nMail: #{response.attributes['mail']}\n"
  else
    res.status = 403
    res.body = "No login. #{response.errors.join(' ')}\n"
  end
end
trap("INT") { server.shutdown }
server.start
