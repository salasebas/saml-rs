FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    apache2 libapache2-mod-shib=3.5.0+dfsg-2+deb13u2 shibboleth-sp-utils=3.5.0+dfsg-2+deb13u2 \
    openssl python3 && rm -rf /var/lib/apt/lists/*
WORKDIR /etc/shibboleth
RUN a2enmod ssl shib && mkdir -p /run/shibboleth && echo authenticated >/var/www/html/private
COPY apache.conf /etc/apache2/sites-enabled/peer.conf
COPY shibboleth2.xml peer.py ./
CMD ["python3", "peer.py"]
