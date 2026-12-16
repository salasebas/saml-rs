# Try a local Axum identity provider with ruby-saml

Use a test account to sign in to a Ruby service provider (SP) or decline
the request. The [in-process example](../sso.rs) uses saml-rs on both sides.
Here [ruby-saml 1.18.1](https://github.com/SAML-Toolkits/ruby-saml/tree/v1.18.1)
creates the request and verifies the response independently.

Run this unpublished example only on your own machine. Anyone with the
repository has the signing keys. The account buttons perform no authentication.

## Start both processes

Use the repository's Rust toolchain and Ruby with RubyGems. The walkthrough
uses Ruby 3.4.9. Run these commands from the repository root.

1. Install the two gems in your Ruby environment.

   ```sh
   gem install ruby-saml:1.18.1 webrick:1.9.2
   ```

2. Pipe the SP metadata into the identity provider (IdP). Use only the
   output of the local script. The IdP checks the entity ID but trusts
   the supplied certificate and assertion consumer service (ACS) URL.

   ```sh
   ruby examples/axum-idp/sp.rb metadata | cargo run -p axum-idp
   ```

3. After you see `IdP ready`, start the SP in a second terminal. It reads
   the [IdP metadata](http://127.0.0.1:3101/metadata) once at startup.

   ```sh
   ruby examples/axum-idp/sp.rb
   ```

## Try a decision

Open [the SP login](http://127.0.0.1:3100/login). Keep the numeric host
so that the browser sends the SP cookie to the ACS. The SP redirects your
browser with a signed AuthnRequest. The IdP verifies the raw query and
checks for replay before it shows the accounts.

Choose **Use alice@example.com** or **Use bob@example.com** within five
minutes. The IdP signs the assertion and response. Your browser posts the
form to the Ruby ACS. If JavaScript is off, select **Continue**.
The SP checks the cookie and RelayState, then asks ruby-saml to validate
the response against the request ID and IdP certificate. For Alice you see

```text
Signed in as alice@example.com
Mail: alice@example.com
```

Open the SP login again and choose **Decline**. The IdP returns
`Responder / RequestDenied`. The SP shows `No login` with HTTP 403.
Treat error text as diagnostic only. Ruby can report an unsuccessful
status before it verifies the signature.

## Reset and limitations

Start each attempt at the SP login. Each process keeps one pending login.
A new attempt replaces the previous one. Neither process creates a login
session or implements logout. To clear pending state and the replay cache,
press Ctrl+C in both terminals. Restart both processes in order. The next
login replaces the browser cookie.

A production application needs HTTPS, private signing keys, trusted
metadata, user authentication, and a policy for releasing attributes.
Bind decisions to authenticated sessions, store pending requests and
replay records across workers, and enforce session expiry and logout.
