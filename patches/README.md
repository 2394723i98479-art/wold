# Patches

## sing-box-v1.14.9-hot-users-r1.patch

Applies to [SagerNet/sing-box](https://github.com/SagerNet/sing-box) tag `v1.14.9`
(commit `45705f2fd5aaece9b64ee55802b5ec04e658c6a0`).

What it changes: on `SIGHUP`, when the new configuration differs from the running one
only in `users` / `padding_scheme` of anytls inbounds (and
`experimental.v2ray_api.stats.users`), the change is applied to the running instance.
No listener is closed and no session of a user that is still listed is touched;
sessions of removed users are closed. Any other difference takes upstream's full
reload, and that path now also closes the anytls sessions the old instance accepted.
The outcome of each reload request is written to `reload.status` in the working
directory as `<unix time in ns> <pid> <hot|full|error>`.

The in-place path is compiled in only with the build tag `with_hot_users`.

Build (this is how the binaries attached to the release
`sing-box-v1.14.9-hot-users-r1` were produced, Go 1.26.11):

```sh
git clone --depth 1 --branch v1.14.9 https://github.com/SagerNet/sing-box && cd sing-box
git apply ../sing-box-v1.14.9-hot-users-r1.patch
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
  -tags "$(cat release/DEFAULT_BUILD_TAGS_OTHERS),with_v2ray_api,with_hot_users" \
  -ldflags "-X 'github.com/sagernet/sing-box/constant.Version=1.14.9-hu1' $(cat release/LDFLAGS) -s -w -buildid=" \
  -o sing-box-linux-amd64 ./cmd/sing-box
```

License: GPL-3.0-or-later, the same as upstream.
