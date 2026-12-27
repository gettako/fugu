FROM rust:1.100.1-alpine AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked --target-dir /target && cp /target/release/fugu /fugu

FROM scratch
COPY --from=build /fugu /fugu
USER 65532:65532
EXPOSE 8480
ENTRYPOINT ["/fugu"]
