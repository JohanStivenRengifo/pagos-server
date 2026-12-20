# syntax=docker/dockerfile:1
FROM golang:1.27.5-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# timetzdata embebe la zona America/Bogota en el binario.
RUN CGO_ENABLED=0 go build -trimpath -tags timetzdata -ldflags="-s -w" -o /out/pagos-server ./cmd/server

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/pagos-server /pagos-server
# El usuario nonroot no puede abrir el puerto 25; Fly publica 25 hacia 2525.
ENV HTTP_ADDR=:8080 \
    SMTP_ADDR=:2525
EXPOSE 8080 2525
USER nonroot:nonroot
ENTRYPOINT ["/pagos-server"]
