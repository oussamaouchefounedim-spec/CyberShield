set -eu
export HOME=$(mktemp -d)
export XDG_RUNTIME_DIR=$(mktemp -d)
export PYTHON_KEYRING_BACKEND=keyring.backends.SecretService.Keyring
head -c 32 /dev/urandom | base64 | gnome-keyring-daemon --unlock --components=secrets >/dev/null
export TMPDIR=$(mktemp -d)
if [ "$1" = src ]; then
 python -B privacy_tests.py --native
 xvfb-run -a python -B desktop.py --test --proof /tmp/source25.json
else
 xvfb-run -a "$@" --test --proof /tmp/run25.json
fi
