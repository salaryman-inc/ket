ARG BASE
FROM ${BASE} AS build
RUN echo PRIVATE_SENTINEL
FROM alpine:3 AS runtime
COPY --from=build /bin/app /app
