FROM debian:trixie-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y \
    apache2 curl libxml2-utils libapache2-mod-shib=3.5.0+dfsg-2+deb13u2
COPY check.sh /check.sh
ENTRYPOINT ["sh", "/check.sh"]
