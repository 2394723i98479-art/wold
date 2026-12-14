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

## sing-box-v1.14.9-hot-users-r2.patch

Applies to the same tag (`v1.14.9`, commit `45705f2fd5aaece9b64ee55802b5ec04e658c6a0`).
It contains everything in r1 and one more change.

What it adds: a stream of an anytls session carries its data in frames, and the
length field of a frame has 16 bits. The library sends whatever one `Write`
hands it as a single frame. A write of more than 65535 bytes therefore goes out
under a wrapped length while all of its bytes are sent, and the receiving side
then reads payload as frame headers: it closes the session on a bogus command,
or waits inside a frame that never ends. The copy loops for TCP stay below that
size. A UDP flow carried as UDP-over-TCP does not when it is read from a
connected socket (route option `udp_connect`): such a socket is read in batches
of up to 64 packets, and a batch is merged into one write. Bursts of 47 or more
full-size packets were enough.

With this patch the anytls inbound hands every stream on behind a `Write` that
passes writes of up to 65535 bytes through unchanged and cuts longer ones into
consecutive frames, under one lock, so the receiver gets the same bytes in the
same order. The first split on a stream is logged at debug level.

The limit is compiled in only with the build tag `with_stream_write_limit`.
`sing-box version` lists the tag, and `scripts/node-daily-maintenance.sh` adds
the `udp_connect` rule only where the installed binary lists it.

Tests (the last one is a control that shows the failure without the limit):

```sh
go test -tags with_stream_write_limit -run TestStream ./protocol/anytls/
```

Build (this is how the binaries attached to the release
`sing-box-v1.14.9-hot-users-r2` were produced, Go 1.26.11):

```sh
git clone --depth 1 --branch v1.14.9 https://github.com/SagerNet/sing-box && cd sing-box
git apply ../sing-box-v1.14.9-hot-users-r2.patch
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
  -tags "$(cat release/DEFAULT_BUILD_TAGS_OTHERS),with_v2ray_api,with_hot_users,with_stream_write_limit" \
  -ldflags "-X 'github.com/sagernet/sing-box/constant.Version=1.14.9-hu2' $(cat release/LDFLAGS) -s -w -buildid=" \
  -o sing-box-linux-amd64 ./cmd/sing-box
```

License: GPL-3.0-or-later, the same as upstream.
