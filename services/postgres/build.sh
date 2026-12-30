#!/usr/bin/env bash
# Compile PostgreSQL pour macOS, réduit à ce qu'Oasys utilise : le serveur, ses clients et les
# extensions de contrib. OpenSSL (TLS et pgcrypto) est lié statiquement : rien ne dépend de Homebrew.
# Sortie : ~/.oasys/services/postgres
set -euo pipefail

postgres_version=17.12
postgres_sha256=9cf136a703d8ee2f83465c43be4e9e8e7930c82b0bfba13be7e2537be769ac55
openssl_version=3.5.10
openssl_sha256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03

services="${OASYS_SERVICES_DIR:-$HOME/.oasys/services}"
prefix="$services/postgres"
work="${OASYS_BUILD_DIR:-$HOME/.oasys/services/build}/postgres"
jobs="${OASYS_BUILD_JOBS:-$(sysctl -n hw.perflevel0.physicalcpu)}"
export MACOSX_DEPLOYMENT_TARGET=26.0

rm -rf "$work"
mkdir -p "$work" "$services"
trap 'rm -rf "$work"' EXIT

fetch() {
  local url=$1 sha256=$2 archive
  archive="$work/$(basename "$url")"
  curl --fail --silent --show-error --location --retry 3 --output "$archive" "$url"
  echo "$sha256  $archive" | shasum -a 256 --check --quiet
  tar -xf "$archive" -C "$work"
  rm "$archive"
}

echo "OpenSSL $openssl_version"
fetch "https://github.com/openssl/openssl/releases/download/openssl-$openssl_version/openssl-$openssl_version.tar.gz" "$openssl_sha256"
(
  cd "$work/openssl-$openssl_version"
  # legacy : les algorithmes anciens de pgcrypto (bf, cast5) y sont, sans module à charger.
  ./Configure darwin64-arm64-cc --prefix="$work/openssl" --libdir=lib --openssldir=/private/etc/ssl \
    no-shared no-module no-apps no-docs no-tests enable-legacy
  make -j "$jobs" build_libs
  make install_dev
) > "$work/openssl.log" 2>&1 || { tail -40 "$work/openssl.log" >&2; exit 1; }

echo "PostgreSQL $postgres_version"
fetch "https://ftp.postgresql.org/pub/source/v$postgres_version/postgresql-$postgres_version.tar.bz2" "$postgres_sha256"
(
  cd "$work/postgresql-$postgres_version"
  # Le contrôle vise libpq, qui ne doit jamais quitter le programme qui l'utilise. OpenSSL, lié
  # dedans, appelle atexit et pthread_exit à la fin de ses propres fils d'exécution.
  sed -i '' 's/grep -v -e __cxa_atexit/& -e _atexit -e _pthread_exit/' src/interfaces/libpq/Makefile
  grep -q -e '-e _pthread_exit' src/interfaces/libpq/Makefile
  # Pas d'ICU : les bases utilisent la locale C.UTF-8 intégrée, la même sur tous les Mac.
  ./configure --prefix="$prefix" --with-ssl=openssl --with-uuid=e2fs \
    --without-icu --without-readline \
    CFLAGS=-O2 CPPFLAGS="-I$work/openssl/include" LDFLAGS="-L$work/openssl/lib"
  make -j "$jobs" world-bin
  make install-world-bin DESTDIR="$work/root"
) > "$work/postgres.log" 2>&1 || { tail -40 "$work/postgres.log" >&2; exit 1; }

built="$work/root$prefix"
rm -rf "$built/include" "$built/lib/pkgconfig" "$built/lib/pgxs"
find "$built/lib" -name '*.a' -delete
# Outils de développement et de réplication, sans usage ici.
(cd "$built/bin" && rm -f ecpg pg_config pgbench pg_basebackup pg_receivewal pg_recvlogical \
  pg_createsubscriber pg_combinebackup pg_test_fsync pg_test_timing oid2name vacuumlo)
binaries() {
  find "$built/bin" "$built/lib" -type f \( -perm -100 -o -name '*.dylib' \) -exec "$@" {} +
}
# Dans cet ordre : macOS tue un programme modifié après sa signature.
{ binaries strip -x && binaries codesign --force --sign -; } 2> "$work/sign.log" \
  || { cat "$work/sign.log" >&2; exit 1; }
if otool -L "$built/bin/postgres" "$built"/lib/*.dylib | grep -E '^\s+(/opt|/usr/local)'; then
  echo "dépendance hors de macOS" >&2
  exit 1
fi

"$built/bin/postgres" --version
rm -rf "$prefix.previous"
[[ ! -d "$prefix" ]] || mv "$prefix" "$prefix.previous"
mv "$built" "$prefix"
rm -rf "$prefix.previous"
echo "PostgreSQL : $prefix"
