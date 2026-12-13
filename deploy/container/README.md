# Containers (A21) — untested

`Dockerfile` and `compose.yaml` build and run `keyway-server` as a non-root user (uid 10001) with a read-only root file
system, all capabilities dropped and data in the `/data` volume. They were written without a container runtime on the
build machine, so **they have not been built or run**. Treat them as a starting point and test them first.

- The connector and agent are in the same image: `docker run --entrypoint /opt/keyway/keyway-connector ...`.
- Kernel-level features are not used, so no extra privileges are needed.
- Put the API certificate at `/data/api.pfx` and pass its password in `KEYWAY_API_CERT_PASSWORD`, or terminate TLS in a
  reverse proxy and drop `--api-public`/`--api-cert`.

Also here, equally untested:

- `../helm/keyway-server/`: a Helm chart (one-replica StatefulSet, non-root, read-only root file system, console not
  exposed; `NOTES.txt` has the one-time `init`).
- `connector-sidecar.yaml`: a connector as a sidecar next to an app container. It shares the pod network, so the
  resource address `127.0.0.1:8080` reaches only that app, which then needs no Service or Ingress.

A Kubernetes operator (F61) is not built.
