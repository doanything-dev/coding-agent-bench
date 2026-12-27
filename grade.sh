#!/bin/bash
# Grade a workspace with the hidden tests in a container without network access. Usage: grade.sh TASK WORKSPACE
cd "$(dirname "$0")"
docker run --rm --network none -e PYTHONPATH=/work -e PYTHONDONTWRITEBYTECODE=1 -v "$2":/work -v "$PWD/tasks/$1/hidden":/hidden:ro agent-bench python3 -m pytest -q -p no:cacheprovider --rootdir=/work --import-mode=importlib /hidden 2>&1
