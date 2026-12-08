#!/bin/bash

set -exo pipefail

mkdir -p ./staging

# Move the converter binary into staging, the input argument to the script
# determines whether a release or debug converter is used
cp ../../tools/container-converter/target/$1/container-converter ./staging
mv ./staging/container-converter ./staging/server

# Check if nitro base images exist, build them if not
if ! docker image inspect enclave-base > /dev/null 2>&1 || ! docker image inspect parent-base-nitro > /dev/null 2>&1; then
    SALMIAC_PLATFORM=nitro ../../scripts/build-base-images.sh
fi

# Package the enclave and parent base images for the converter
docker save -o ./staging/enclave-base.tar enclave-base
docker save -o ./staging/parent-base.tar parent-base-nitro

# Build the converter
docker build --no-cache -t nitro-converter .
