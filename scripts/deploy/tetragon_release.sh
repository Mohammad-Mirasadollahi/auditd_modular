# shellcheck shell=sh
# The release of Tetragon that deploy.sh --tetragon installs and offline-bundle.sh --tetragon fetches. Sourced by both: sets TG_VERSION, and by
# tg_release ARCH (as uname -m or Debian name it) tg_arch, tg_file, tg_url and tg_sum.
# SHA-256 as GitHub states them for the files of the release (field "digest"), and as in the release's own .sha256sum files:
# https://api.github.com/repos/cilium/tetragon/releases/tags/v1.8.0
TG_VERSION=v1.8.0
tg_release() {
  case "$1" in
    x86_64|amd64) tg_arch=amd64; tg_sum=e88691c5f05a2a61aba58974a080603050b924c7f13ecc06f3d05172feb05f59 ;;
    aarch64|arm64) tg_arch=arm64; tg_sum=f894ff7fc0fe1d7c778bee183fd6710b4b70fc3269ce06994e8637c485c1f2af ;;
    *) return 1 ;;
  esac
  tg_file=tetragon-$TG_VERSION-$tg_arch.tar.gz
  tg_url=https://github.com/cilium/tetragon/releases/download/$TG_VERSION/$tg_file
}
