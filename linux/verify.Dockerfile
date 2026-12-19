FROM debian:12-slim
COPY CyberShield-Linux-amd64.deb /tmp/
RUN apt-get update && apt-get install -y --no-install-recommends /tmp/CyberShield-Linux-amd64.deb && cybershield --test-local-models
RUN apt-get install -y --no-install-recommends xvfb xauth x11-utils fonts-dejavu-core && useradd -m tester
USER tester
RUN LANG=C.UTF-8 xvfb-run -a sh -c 'cybershield & pid=$!; sleep 6; xwininfo -root -tree | tee /dev/stderr | grep "CyberShield"; r=$?; kill "$pid"; exit "$r"'


