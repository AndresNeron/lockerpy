#!/bin/bash
set -e

# --- CONFIGURATION ---
APP_NAME="locker"                     # Name of the global command (e.g., /usr/local/bin/locker)
VENV_NAME="cipherEnv"                 # Virtual environment folder name
MAIN_SCRIPT="src/lockerpy/locker.py"  # Relative path to the executable entry point
PYTHON_MODULE="lockerpy.locker"       # Python module entry point for python3 -m
# ---------------------

# Determine absolute project path from where installer is run
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "==> Creating virtual environment ($VENV_NAME)..."
virtualenv "$PROJECT_DIR/$VENV_NAME" --python=3

echo "==> Installing dependencies..."
source "$PROJECT_DIR/$VENV_NAME/bin/activate"
pip install --upgrade pip
if [ -f "$PROJECT_DIR/requirements.txt" ]; then
    pip install -r "$PROJECT_DIR/requirements.txt"
fi

echo "==> Generating global wrapper script..."
WRAPPER_PATH="/usr/local/bin/$APP_NAME"

# Write the wrapper script using quoted 'EOF' to preserve internal variables
sudo tee "$WRAPPER_PATH" > /dev/null << 'EOF'
#!/bin/bash
export ORIGINAL_PWD="$PWD"
cd "__PROJECT_DIR__"
source "__VENV_NAME__/bin/activate"
export PYTHONPATH="__PROJECT_DIR__/src"
exec python3 -m __PYTHON_MODULE__ "$@"
EOF

# Inject the actual variable values into the wrapper template
sudo sed -i "s|__PROJECT_DIR__|$PROJECT_DIR|g" "$WRAPPER_PATH"
sudo sed -i "s|__VENV_NAME__|$VENV_NAME|g" "$WRAPPER_PATH"
sudo sed -i "s|__PYTHON_MODULE__|$PYTHON_MODULE|g" "$WRAPPER_PATH"

sudo chmod +x "$WRAPPER_PATH"

# We also need to compile and distribute the necessary binaries for liboqs-python dependency
install_dependency(){
	sudo apt-get update -y
	sudo apt-get install -y cmake ninja-build git build-essential libssl-dev
	sudo apt install -y gcc-aarch64-linux-gnu g++-aarch64-linux-gnu

	cd ~/GitHub
	rm -rf liboqs/build ~/_oqs_arm64
	cmake -S liboqs -B liboqs/build -GNinja \
	  -DCMAKE_SYSTEM_NAME=Linux \
	  -DCMAKE_SYSTEM_PROCESSOR=aarch64 \
	  -DCMAKE_C_COMPILER=aarch64-linux-gnu-gcc \
	  -DBUILD_SHARED_LIBS=ON \
	  -DOQS_USE_OPENSSL=OFF \
	  -DOQS_MINIMAL_BUILD="KEM_ml_kem_768;KEM_ml_kem_1024" \
	  -DOQS_BUILD_ONLY_LIB=ON \
	  -DCMAKE_INSTALL_PREFIX="$HOME/_oqs_arm64"
	cmake --build liboqs/build -j$(nproc)
	cmake --install liboqs/build
}

echo "==> Installation complete! '$APP_NAME' is now available globally."
