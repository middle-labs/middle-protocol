# syntax=docker/dockerfile:1.6
FROM rust:1.96-bookworm@sha256:a339861ae23e9abb272cea45dfafde21760d2ce6577a70f8a926153677902663 AS nsm
WORKDIR /nsm
ADD --checksum=sha256:7f568012946c4f93eebd35a37541c6f8b9d2d4216792726a2b1d7b201d30a7ad https://codeload.github.com/aws/aws-nitro-enclaves-nsm-api/tar.gz/refs/tags/v0.5.2 /tmp/nsm.tar.gz
COPY offchain/provider.nsm.lock ./Cargo.lock
RUN tar -xzf /tmp/nsm.tar.gz --strip-components=1 && cargo build --locked --package nsm-lib --release

FROM python:3.12.13-slim-bookworm@sha256:4766d8b510c428e595d74b9cc5bbb2fae8e26316fffb4adc89908d79aacd58a2
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1
COPY --from=nsm /nsm/target/release/libnsm.so /usr/local/lib/libnsm.so
COPY offchain/provider.requirements.txt ./
RUN pip install --no-cache-dir --only-binary=:all: -r provider.requirements.txt
COPY offchain/provider.py offchain/tee.py ./
CMD ["/usr/local/bin/python", "-u", "/app/provider.py"]
