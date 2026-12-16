FROM alpine:3.22
RUN apk add --no-cache php84 php84-ctype php84-dom php84-fileinfo php84-iconv \
    php84-intl php84-mbstring php84-openssl php84-session php84-simplexml \
    php84-tokenizer php84-xml php84-xmlreader php84-xmlwriter php84-zlib
WORKDIR /app
ADD --checksum=sha256:1394883cc15fb532b9cbac899377caac72163aaab964c0c67a793a69142a8902 https://github.com/simplesamlphp/simplesamlphp/releases/download/v2.5.2/simplesamlphp-2.5.2-full.tar.gz /tmp/idp.tar.gz
RUN tar xzf /tmp/idp.tar.gz --strip-components=1 && rm /tmp/idp.tar.gz
COPY config.php authsources.php config/
COPY saml20-*.php metadata/
USER nobody
CMD ["php84", "-S", "0.0.0.0:8499", "-t", "public"]
