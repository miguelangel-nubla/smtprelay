# smtprelay image

Container image of [decke/smtprelay](https://github.com/decke/smtprelay), which publishes release binaries but
no image, built from source at each upstream release.

```
ghcr.io/miguelangel-nubla/smtprelay:v1.14.0   # also v1.14, v1, latest
```

- **Empty image:** `FROM scratch` with two static binaries and the CA bundle (`/etc/ssl/certs/ca-certificates.crt`).
  No shell, no package manager, no base image to patch. Runs as `65532:65532`. Platforms: `linux/amd64`,
  `linux/arm64`.
- **Same build as upstream's binaries:** the release tag, `CGO_ENABLED=0`,
  `-X main.appVersion=<tag> -X main.buildTime=<tagged commit time>`.
- **Follows upstream, unattended:** a daily workflow builds an image when upstream publishes a new release, and
  creates a GitHub release here with the same tag, linking upstream's notes and giving the image digest. A push to
  `main` or a manual run rebuilds the latest release. Each image is one multi-platform index with SBOM and
  provenance attestations. Every run re-enables its own workflow, because GitHub switches off schedules in public
  repositories after 60 days without activity, and upstream can go longer between releases.

## Binaries

- `/smtprelay`: the entrypoint. Pass its flags as the command, e.g. `-config=/data/smtprelay.ini`.
- `/smtpcheck`: sends one message through an SMTP server over implicit TLS with AUTH PLAIN, and exits non-zero
  on any failure. Point it at the relay itself and a dead man's switch address (e.g. healthchecks.io's email
  pings) to check the whole path periodically: certificate, login, relay, delivery.

```
/smtpcheck -server smtp.example.com:465 -auth-file /data/check-auth -to <uuid>@hc-ping.com -message /data/email.txt
```

`-auth-file` holds `user:password` on its first line. `-message` is a complete message (headers, blank line,
body). `-from` sets the envelope sender (default: the null sender `<>`). `-timeout` defaults to 30s.

## Compose example

```yaml
services:
  smtprelay:
    image: ghcr.io/miguelangel-nubla/smtprelay:v1.14.0
    working_dir: /data
    command: ["-config=smtprelay.ini"]
    ports: ["465:465", "587:587"]
    volumes:
      - ./data:/data:ro
      - ./tls:/etc/certificates:ro
    labels:
      # with Ofelia: send the check message every 5 hours
      ofelia.enabled: "true"
      ofelia.job-exec.check.schedule: "12 */5 * * *"
      # the image has no /etc/passwd: run as its uid, Ofelia's default user "nobody" does not exist in it
      ofelia.job-exec.check.user: "65532"
      ofelia.job-exec.check.command: >-
        /smtpcheck -server smtp.example.com:465 -auth-file /data/check-auth
        -to <uuid>@hc-ping.com -message /data/email.txt
```

## License

MIT, see [LICENSE](LICENSE). smtprelay itself is MIT licensed by its authors; its license ships in the image as
`/LICENSE.smtprelay`.
