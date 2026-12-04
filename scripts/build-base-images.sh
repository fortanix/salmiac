#!/bin/bash

set -exo pipefail

# shellcheck source-path=SCRIPTDIR
source "$(dirname "${BASH_SOURCE[0]}")/inc.sh"

get_image_tag() {
  tagfile_path="$1"
  tag=$(cat "${tagfile_path}")

  if [[ -n "${TAG_SUFFIX}" ]]; then
    echo "${tag}-${TAG_SUFFIX}"
  else
    echo "$tag"
  fi
}

artifacts_dir="${repo_root}/artifacts"

mkdir -p "${artifacts_dir}/${SALMIAC_PLATFORM}"
images_file="${artifacts_dir}/docker_images"
rm -f "${images_file}"

pushd docker
if [ "${SKIP_ENCLAVE_BASE}" != "true" ]; then
  ENCLAVE_TAG=$(get_image_tag enclave-base/tag)
  export ENCLAVE_TAG
  ENCLAVE_IMAGE_NAME="${ENCLAVE_IMAGE:-enclave-base}"
  export ENCLAVE_IMAGE="${ENCLAVE_IMAGE_NAME}:${ENCLAVE_TAG}"
  docker build --no-cache -t "${ENCLAVE_IMAGE}" -t "${ENCLAVE_IMAGE_NAME}:latest" ./enclave-base
  echo "$ENCLAVE_IMAGE" >> "$images_file"
  if [ "${SKIP_ENCLAVE_BASE}" != "true" ]; then
    docker save "$ENCLAVE_IMAGE" -o "${artifacts_dir}/enclave-base.tar"
  fi
fi

case "$SALMIAC_PLATFORM" in
  nitro)
    PARENT_TAG=$(get_image_tag nitro/parent-base/tag)
    export PARENT_TAG
    PARENT_IMAGE_NAME="${PARENT_IMAGE:-parent-base-nitro}"
    export PARENT_IMAGE="${PARENT_IMAGE_NAME}:${PARENT_TAG}"
    docker build --no-cache --build-context common-build-context=./common-build-context -t "$PARENT_IMAGE" -t "${PARENT_IMAGE_NAME}:latest" nitro/parent-base/
    echo "$PARENT_IMAGE" >> "$images_file"
    popd
    docker save "$PARENT_IMAGE" -o "${artifacts_dir}/nitro/parent-base.tar"
    ;;
  snp | tdx | simulator)
    PARENT_TAG=$(get_image_tag qemu/parent-base/tag)
    export PARENT_TAG
    PARENT_IMAGE_NAME="${PARENT_IMAGE:-parent-base-${SALMIAC_PLATFORM}}"
    export PARENT_IMAGE="${PARENT_IMAGE_NAME}:${PARENT_TAG}"
    echo "$PARENT_IMAGE" >> "$images_file"
    docker build --no-cache qemu/parent-base --build-context common-build-context=./common-build-context -t "$PARENT_IMAGE" -t "${PARENT_IMAGE_NAME}:latest"
    docker save "$PARENT_IMAGE" -o "${artifacts_dir}/${SALMIAC_PLATFORM}/parent-base.tar"
    
    if [[ "${SKIP_ENCLAVE_BASE_GPU}" != "true" ]]; then
      ENCLAVE_GPU_TAG=$(get_image_tag enclave-base-gpu/tag)
      export ENCLAVE_GPU_TAG
      ENCLAVE_GPU_IMAGE_NAME="${ENCLAVE_GPU_IMAGE:-enclave-base-gpu}"
      export ENCLAVE_GPU_IMAGE="${ENCLAVE_GPU_IMAGE_NAME}:${ENCLAVE_GPU_TAG}"
      cp -a "staging/${SALMIAC_PLATFORM}/kernel_enabled_gpu/nvidia-artifacts.tar.gz" common-build-context/.
      docker build --no-cache enclave-base-gpu --build-context common-build-context=./common-build-context -t "$ENCLAVE_GPU_IMAGE" -t "${ENCLAVE_GPU_IMAGE_NAME}:latest"
      echo "$ENCLAVE_GPU_IMAGE" >> "$images_file"
      popd
      docker save "$ENCLAVE_GPU_IMAGE" -o "${artifacts_dir}/${SALMIAC_PLATFORM}/enclave-base-gpu.tar"
    else
      popd
    fi
    ;;
esac
