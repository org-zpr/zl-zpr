# devenv/Dockerfile

A Debian build environment for this repository: the Cap'n Proto compiler
(`capnproto`), the Rust toolchain named in the root `rust-toolchain.toml`, and
Valkey (redis). CI does not use it: the workflows run on GitHub's own runners.
It is for building locally in a container (`docs/BUILD.md`, "Building in the
container").

This is container id `dev-env`


## To install into github

### Automated Way (Recommended)

Use the build-docker workflow in this repository.

Actions -> Create and publish a Docker Image

> [!IMPORTANT]
> This will run automatically when you merge a PR that updates the Dockerfile

### Manual Way

1. You need to generate a "classic" access token with permissions to write to the
   package repository, via <https://github.com/settings/tokens/new>.

2. Build image as usual with docker (`docker build .` in this directory).

3. Login to the github package repository:

```bash
# First put your token into env var (eg) $GH_TOK
echo $GH_TOK | docker login ghcr.io -u <YOUR_GITHUB_EMAIL> --password-stdin
```

4. Tag the image with the ghcr name:

```bash
docker tag <THE_IMAGE_ID> ghcr.io/org-zpr/dev-env
```

5. Push

```bash
docker image push ghcr.io/org-zpr/dev-env
```
