FROM rust:1.92-slim-bookworm@sha256:f1f73538ebe623fd3673a35aff3df358ae1084c64c55646516e5b17b321b6c9b AS builder
WORKDIR /source
COPY Cargo.toml Cargo.lock build.rs ./
COPY crates crates
COPY examples examples
COPY src src
RUN cargo build --locked -p axum-sp --no-default-features --features crypto-rustcrypto

FROM python:3.11-slim-bookworm@sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1
RUN apt-get update && apt-get install -y --no-install-recommends nginx=1.22.1-9+deb12u12 openssl=3.0.22-1~deb12u2 xmlsec1=1.2.37-2 && rm -rf /var/lib/apt/lists/*
WORKDIR /suite
COPY interop/spid/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
ADD --checksum=sha256:c1d112e3abba75cedc0295c49ac9edbcfb7b1a909d97903cdcdc3d01a56b3e01 https://codeload.github.com/italia/spid-sp-test/tar.gz/cf172c5d17cc7ef7d2364d5f1417d7e9dda1ebc8 tool.tar.gz
RUN tar xzf tool.tar.gz --strip-components=1
ENV PYTHONPATH=/suite/src
COPY --from=builder /source/target/debug/axum-sp /usr/local/bin/
COPY interop/spid/ /test/
WORKDIR /test
CMD ["sh", "start"]
