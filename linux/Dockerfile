FROM python:3.12-slim-bookworm AS build
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends binutils libegl1 libgl1 libxkbcommon-x11-0 libxcb-cursor0 libxcb-icccm4 libxcb-keysyms1 libxcb-shape0 libxcb-xinerama0 libxcb-randr0 libxcb-render-util0 libdbus-1-3 libfontconfig1 libglib2.0-0 libgomp1 libx11-xcb1 xvfb xauth fonts-dejavu-core && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt pyinstaller
COPY . .
RUN python prepare_models.py && python -m PyInstaller -y CyberShield.spec
RUN sh linux/package.sh
FROM scratch
COPY --from=build /out/ /
