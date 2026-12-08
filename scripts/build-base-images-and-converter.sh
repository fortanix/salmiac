#!/bin/bash

set -eo pipefail

# shellcheck source-path=SCRIPTDIR
source "$(dirname "${BASH_SOURCE[0]}")/inc.sh"

source "${scripts_dir}"/build-base-images.sh
source "${scripts_dir}"/build-converter.sh