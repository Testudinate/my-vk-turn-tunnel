# vkturn-server: статический бинарник в пустом образе (без оболочки и пакетов).
#
#   docker build -t vkturn-server .                              # сервер
#   docker build --target loopcheck -t vkturn-loopcheck .        # утилита проверки (для smoke-теста)
#
# Docker Hub отдаёт 429 при исчерпанном анонимном лимите — подмените образ сборки:
#   docker build --build-arg GO_IMAGE=public.ecr.aws/docker/library/golang:1.26-alpine .
# Если сборка идёт за прокси с перехватом TLS, передайте его сертификат:
#   docker build --build-arg CA_BUNDLE_PEM="$(cat ca.pem)" .
# Сборка Go от Microsoft (mcr.microsoft.com/oss/go/microsoft/golang) включает
# GOEXPERIMENT=systemcrypto, которому нужен cgo; для статического бинарника выключаем:
#   docker build --build-arg GOEXPERIMENT=nosystemcrypto \
#     --build-arg GO_IMAGE=mcr.microsoft.com/oss/go/microsoft/golang:1.26-bookworm .
ARG GO_IMAGE=golang:1.26-alpine

# ---------- сборка ----------
FROM ${GO_IMAGE} AS build
ARG VERSION=dev
ARG CA_BUNDLE_PEM=""
# Пусто по умолчанию (официальный образ Go): пустая переменная равна «не задано».
ARG GOEXPERIMENT=""
# GOTOOLCHAIN=local: не скачивать «подходящий» компилятор молча, а упасть с понятной ошибкой.
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-trimpath GOCACHE=/gocache GOMODCACHE=/gomod \
    GOEXPERIMENT=${GOEXPERIMENT}
WORKDIR /src

RUN if [ -n "$CA_BUNDLE_PEM" ]; then printf '%s\n' "$CA_BUNDLE_PEM" >> /etc/ssl/certs/ca-certificates.crt; fi

# Зависимости отдельным слоем: правка кода не перекачивает модули.
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/gomod go mod download

COPY core ./core
COPY server ./server
COPY tools ./tools
RUN --mount=type=cache,target=/gomod --mount=type=cache,target=/gocache \
    go build -buildvcs=false \
      -ldflags "-s -w -X github.com/Testudinate/my-vk-turn-tunnel/server/internal/relay.Version=${VERSION}" \
      -o /out/vkturn-server ./server/cmd/vkturn-server \
 && go build -buildvcs=false -ldflags "-s -w" -o /out/loopcheck ./tools/loopcheck

# ---------- утилита проверки (только для smoke-теста) ----------
FROM scratch AS loopcheck
COPY --from=build /out/loopcheck /loopcheck
USER 10001:10001
ENTRYPOINT ["/loopcheck"]

# ---------- сервер (последняя стадия — собирается по умолчанию) ----------
FROM scratch AS server
ARG VERSION=dev
LABEL org.opencontainers.image.title="vkturn-server" \
      org.opencontainers.image.description="DTLS-SRTP relay to a local WireGuard" \
      org.opencontainers.image.source="https://github.com/Testudinate/my-vk-turn-tunnel" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=build /out/vkturn-server /vkturn-server
USER 10001:10001
EXPOSE 56010/udp
# Проверка идёт в сетевом пространстве контейнера (при network_mode: host — хоста):
# админ-HTTP слушает только 127.0.0.1.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/vkturn-server", "-healthcheck"]
ENTRYPOINT ["/vkturn-server"]
