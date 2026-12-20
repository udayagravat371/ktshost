# Official Debian / Ubuntu Submission Guide

Everything in this repository that can be prepared without a Debian Developer
sponsor or your personal GPG key is already scaffolded:

- `LICENSE` (MIT / Expat)
- `docs/termshare.1` (manpage, symlinked as `kts.1` and `ktsssh.1`)
- `debian/` (`control`, `rules`, `copyright`, `changelog`, `watch`, `source/format`, `gbp.conf`, `ktsssh.links`, `ktsssh.manpages`, `README.Debian`)
- Go module path matches `github.com/udayagravat371/ktshost`
- No package/binary collisions found on `packages.debian.org` for `ktsssh`, `/usr/bin/kts`, or `/usr/bin/termshare`

## Steps You Must Complete Personally

### 1. Pre-submission checklist on a Debian Sid (`unstable`) VM or container
Install packaging tools:
```bash
sudo apt install -y build-essential debhelper dh-golang devscripts sbuild lintian \
  golang-any golang-github-creack-pty-dev golang-golang-x-crypto-dev \
  golang-golang-x-sys-dev golang-golang-x-term-dev
```

Before building:
1. Replace the placeholder `Maintainer` / `Uploaders` email in `debian/control`, `debian/copyright`, and `debian/changelog` with your real name and monitored email address.
2. Check if Debian Sid's packaged `golang-golang-x-crypto-dev`, `golang-golang-x-term-dev`, `golang-golang-x-sys-dev`, and Go compiler versions satisfy `go.mod` when building **offline**. If Debian ships an older Go or `x/*` version, either patch `go.mod` for Debian or wait for Debian to update.
3. Also consider whether Debian reviewers will ask to change `kts`'s default `--tunnel pinggy` (third-party `free.pinggy.io:443`) to opt-in (`--tunnel none` by default) in Debian builds; `debian/README.Debian` already documents this transparently.

### 2. File the ITP (Intent To Package) bug
Run `reportbug wnpp` (select **ITP**) or send this email to `submit@bugs.debian.org`:

```text
To: submit@bugs.debian.org
Subject: ITP: ktsssh -- Instant tmate-style terminal sharing over native SSH

Package: wnpp
Severity: wishlist
Owner: KTS Host <agravatsaumy@gmail.com>

* Package name    : ktsssh
  Version         : 0.4.0
  Upstream Contact: KTS Host <agravatsaumy@gmail.com>
* URL             : https://github.com/udayagravat371/ktshost
* License         : Expat (MIT)
  Programming Lang: Go
  Description     : Instant tmate-style terminal sharing over native SSH

ktsssh (termshare/kts) shares an interactive Unix terminal session over
standard SSH with separate cryptographically random read-only (ro_) and
read-write (rw_) tokens. Guests connect using any unmodified ssh client.

It supports a self-hosted relay server (`termshare server`), a relay client
(`termshare share`), and an embedded single-process host mode (`kts`).
```

Replace `#XXXXXX` in `debian/changelog` with the assigned Debian bug number.

### 3. Build, lint, and sign the source package (Debian Sid)
Download the tagged upstream tarball (replace `0.4.0` if bumping):
```bash
curl -fsSL https://github.com/udayagravat371/ktshost/archive/refs/tags/v0.4.0.tar.gz -o ../ktsssh_0.4.0.orig.tar.gz
dpkg-buildpackage -S -sa
sbuild -d unstable ../ktsssh_0.4.0-1.dsc
lintian -iI ../ktsssh_0.4.0-1_*.changes
```
Fix every Lintian error/warning, then sign with your personal GPG key:
```bash
debsign ../ktsssh_0.4.0-1_source.changes
```

### 4. Upload to `mentors.debian.net` and request sponsorship
1. Create an account and upload your GPG key at https://mentors.debian.net.
2. Upload the signed source package:
   ```bash
   dput mentors ../ktsssh_0.4.0-1_source.changes
   ```
3. Email `debian-go@lists.debian.org` (and file an RFS bug via `mentors.debian.net`'s generated template against `sponsorship-requests`) linking your ITP bug, Salsa/GitHub repo, and mentors upload URL.
4. Once sponsored by a Debian Developer and approved through the FTP-master NEW queue into Debian `unstable` -> `testing`, Ubuntu automatically syncs it into `universe` in the next Ubuntu release cycle.

> Note: Existing already-released OS versions (e.g. Ubuntu 24.04 Noble) do not automatically pick up brand-new Debian packages — keep the GitHub Pages APT repo active for current servers.
