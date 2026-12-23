import subprocess
import sys

subprocess.run([sys.executable]+["-m","PyInstaller","-y","--clean","--name","CyberShield3","--onedir","--add-data","shared.json:.","--add-data","icon.svg:.","--add-data","models:models","--add-data","extension:extension","--add-data","LICENSE:.","--collect-binaries","onnxruntime","--hidden-import","PySide6.QtSvg","--exclude-module","PySide6.QtWebEngineCore","main.py"],check=True)