# syntax=docker/dockerfile:1
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/auth ./cmd/server

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/auth /auth
ENV PORT=8080 TZ=Asia/Kolkata
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/auth"]
