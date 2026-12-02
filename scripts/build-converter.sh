#!/bin/bash

set -eo pipefail

# shellcheck source-path=SCRIPTDIR
source "$(dirname "${BASH_SOURCE[0]}")/inc.sh"

cargo_args=(--locked)

if [ "${FLAVOR}" == "release" ]; then
  cargo_args+=(--release)
fi;

if [ -n "$2" ]; then
  cargo_args+=(--features "${2}")
fi;

SALMIAC_PLATFORM=$SALMIAC_PLATFORM "${scripts_dir}"/build-base-images.sh

pushd "${repo_root}/tools/container-converter"
cargo build "${cargo_args[@]}"
popd
