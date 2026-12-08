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
images_file="${artifacts_dir}/${SALMIAC_PLATFORM}.docker_images"
rm -f "${images_file}"

pushd "${repo_root}"/docker
# Skip generic enclave-base image when building for simulator
# Optionally use SKIP_ENCLAVE_BASE=true to skip building the enclave-base image if you have already built it for another platform
if [[ "${SALMIAC_PLATFORM}" != "simulator" && "${SKIP_ENCLAVE_BASE}" != "true" ]]; then
  ENCLAVE_TAG=$(get_image_tag enclave-base/tag)
  ENCLAVE_IMAGE_NAME="${ENCLAVE_IMAGE_NAME:-enclave-base}"
  export ENCLAVE_IMAGE="${ENCLAVE_IMAGE_NAME}:${ENCLAVE_TAG}"
  docker build --no-cache enclave-base -t "${ENCLAVE_IMAGE}" -t "${ENCLAVE_IMAGE_NAME}:latest"
  docker save "$ENCLAVE_IMAGE" -o "${artifacts_dir}/enclave-base.tar"
  echo "$ENCLAVE_IMAGE" >> "$images_file"
fi

case "$SALMIAC_PLATFORM" in
  nitro)
    PARENT_TAG=$(get_image_tag nitro/parent-base/tag)
    PARENT_IMAGE_NAME="${PARENT_IMAGE_NAME:-parent-base-nitro}"
    export PARENT_IMAGE="${PARENT_IMAGE_NAME}:${PARENT_TAG}"
    docker build --no-cache nitro/parent-base --build-context common-build-context=./common-build-context -t "$PARENT_IMAGE" -t "${PARENT_IMAGE_NAME}:latest"
    docker save "$PARENT_IMAGE" -o "${artifacts_dir}/nitro/parent-base.tar"
    echo "$PARENT_IMAGE" >> "$images_file"
    ;;
  snp | tdx )
    PARENT_TAG=$(get_image_tag qemu/parent-base/tag)
    PARENT_IMAGE_NAME="${PARENT_IMAGE_NAME:-parent-base-${SALMIAC_PLATFORM}}"
    export PARENT_IMAGE="${PARENT_IMAGE_NAME}:${PARENT_TAG}"
    docker build --no-cache qemu/parent-base --build-context common-build-context=./common-build-context -t "$PARENT_IMAGE" -t "${PARENT_IMAGE_NAME}:latest"
    docker save "$PARENT_IMAGE" -o "${artifacts_dir}/${SALMIAC_PLATFORM}/parent-base.tar"
    echo "$PARENT_IMAGE" >> "$images_file"
    
    # Option to skip building the enclave-base-gpu image if you have already built it for another platform
    if [[ "${SKIP_ENCLAVE_BASE_GPU}" != "true" ]]; then
      ENCLAVE_GPU_TAG=$(get_image_tag enclave-base-gpu/tag)
      ENCLAVE_GPU_IMAGE_NAME="${ENCLAVE_GPU_IMAGE_NAME:-enclave-base-gpu}"
      export ENCLAVE_GPU_IMAGE="${ENCLAVE_GPU_IMAGE_NAME}:${ENCLAVE_GPU_TAG}"
      cp -a "staging/${SALMIAC_PLATFORM}/kernel_enabled_gpu/nvidia-artifacts.tar.gz" common-build-context/.
      docker build --no-cache enclave-base-gpu --build-context common-build-context=./common-build-context -t "$ENCLAVE_GPU_IMAGE" -t "${ENCLAVE_GPU_IMAGE_NAME}:latest"
      docker save "$ENCLAVE_GPU_IMAGE" -o "${artifacts_dir}/enclave-base-gpu.tar"
      echo "$ENCLAVE_GPU_IMAGE" >> "$images_file"
    fi
    ;;
  simulator)
    ENCLAVE_TAG=$(get_image_tag simulator/enclave-base/tag)
    ENCLAVE_IMAGE_NAME="${ENCLAVE_IMAGE_NAME:-enclave-base-simulator}"
    export ENCLAVE_IMAGE="${ENCLAVE_IMAGE_NAME}:${ENCLAVE_TAG}"
    docker build --no-cache simulator/enclave-base --build-context common-build-context=./common-build-context -t "$ENCLAVE_IMAGE" -t "${ENCLAVE_IMAGE_NAME}:latest"
    docker save "$ENCLAVE_IMAGE" -o "${artifacts_dir}/simulator/enclave-base.tar"
    echo "$ENCLAVE_IMAGE" >> "$images_file"

    PARENT_TAG=$(get_image_tag simulator/parent-base/tag)
    PARENT_IMAGE_NAME="${PARENT_IMAGE_NAME:-parent-base-simulator}"
    export PARENT_IMAGE="${PARENT_IMAGE_NAME}:${PARENT_TAG}"
    docker build --no-cache simulator/parent-base --build-context common-build-context=./common-build-context -t "$PARENT_IMAGE" -t "${PARENT_IMAGE_NAME}:latest"
    docker save "$PARENT_IMAGE" -o "${artifacts_dir}/simulator/parent-base.tar"
    echo "$PARENT_IMAGE" >> "$images_file"
    ;;
esac

popd
