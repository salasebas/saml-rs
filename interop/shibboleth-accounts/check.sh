set -eu
site=$1
cd /etc/shibboleth
sed -i "
    s|https://sp.example.org/shibboleth|https://$site.example.org/shibboleth|
    s/handlerSSL=\"true\" cookieProps=\"https\"/handlerSSL=\"false\" cookieProps=\"http\"/
    /<CredentialResolver/,/\/>/d
    /<AttributeExtractor/i <MetadataProvider type=\"XML\" path=\"/data/idp.xml\"/>
" shibboleth2.xml
cat >/etc/apache2/conf-enabled/account.conf <<'APACHE'
ServerName localhost
<Location /index.html>
    AuthType shibboleth
    ShibRequestSetting requireSession 1
    Require shib-session
    Header set Account "expr=%{REMOTE_USER}"
</Location>
APACHE
a2enmod headers >/dev/null
mkdir -p /run/shibboleth
shibd -w 10
apache2ctl start

check() {
    persistent="*[local-name()='NameID' and @Format='urn:oasis:names:tc:SAML:2.0:nameid-format:persistent']"
    if [ "$1" = attribute ]; then
        parent="//*[local-name()='Attribute' and @Name='urn:oid:1.3.6.1.4.1.5923.1.1.1.10']/*[local-name()='AttributeValue']"
    else
        parent="//*[local-name()='Subject']"
    fi
    id="$parent/$persistent"
    key=$(base64 -d "/data/$site-$1" | xmllint --xpath "
        concat(count(//$persistent), ' ', $id/@NameQualifier, '!', $id/@SPNameQualifier, '!', $id)" -)
    test "$key" = "1 $2"
    curl -fsS -c /tmp/session --data-urlencode "SAMLResponse@/data/$site-$1" \
        http://localhost/Shibboleth.sso/SAML2/POST -o /dev/null
    account=$(curl -fsS -b /tmp/session -o /dev/null -w '%{http_code} %header{account}' http://localhost/index.html)
    echo "$site $1 $account"
    test "$account" = "200 ${3-$2}"
}

if [ "$site" = a ]; then
    check subject 'https://idp.example.com/metadata!https://a.example.org/shibboleth!Xq7Ac92p'
    check attribute 'https://idp.example.com/metadata!https://a.example.org/shibboleth!Vn9Kp62m'
    check previous-creator 'https://original.example.org/idp!https://a.example.org/shibboleth!Xq7Ac92p' ''
else
    check subject 'https://idp.example.com/metadata!https://b.example.org/shibboleth!Yt4Bj83s'
fi
