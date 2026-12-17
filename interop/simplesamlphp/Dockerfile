FROM alpine:3.22
RUN apk add --no-cache php84 php84-ctype php84-dom php84-fileinfo php84-iconv \
    php84-intl php84-mbstring php84-openssl php84-session php84-simplexml \
    php84-tokenizer php84-xml php84-xmlreader php84-xmlwriter php84-zlib php84-soap
WORKDIR /app
ADD --checksum=sha256:b99ae702f1af5b0645e13ddecf11e7e9954e24988d30c4e34014327d81e55dc3 https://github.com/simplesamlphp/simplesamlphp/releases/download/v2.5.6/simplesamlphp-2.5.6-full.tar.gz /tmp/sp.tar.gz
RUN tar xzf /tmp/sp.tar.gz --strip-components=1 && rm /tmp/sp.tar.gz
COPY config.php config/
COPY saml20-idp-remote.php metadata/
COPY check.php resolve.php ./
USER nobody
CMD ["php84", "-d", "display_errors=stderr", "check.php"]
