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

if [ -e /etc/main_user ]; then
	MAIN_USER=$(cat /etc/main_user)
	CUSTOM_HOME="/home/$MAIN_USER"
else
	CUSTOM_HOME="$HOME"
fi

echo "==> Creating virtual environment ($VENV_NAME)..."
virtualenv "$PROJECT_DIR/$VENV_NAME" --python=3

echo "==> Installing dependencies..."
source "$PROJECT_DIR/$VENV_NAME/bin/activate"
pip install --upgrade pip
if [ -f "$PROJECT_DIR/requirements.txt" ]; then
    pip install -r "$PROJECT_DIR/requirements.txt"
fi

pip install -e "$CUSTOM_HOME/GitHub/lockerpy"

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

# Compile and distribute the necessary binaries for liboqs-python dependency
install_dependency() {
    local arch
    local cross_compile=false
    arch=$(uname -m)

    for arg in "$@"; do
        case "$arg" in
            --cross-compile)
                cross_compile=true
                ;;
            *)
                echo "Unknown argument: $arg" >&2
                return 1
                ;;
        esac
    done

    has_liboqs() {
        local dir="$1/lib"
        [ -d "$dir" ] && compgen -G "$dir/liboqs*" >/dev/null
    }

    if [ "$cross_compile" = true ]; then
        if [ "$arch" != "x86_64" ]; then
            echo "Error: --cross-compile is only supported from an x86_64 host (current: $arch)." >&2
            return 1
        fi
    else
        case "$arch" in
            x86_64)
                if has_liboqs "$CUSTOM_HOME/_oqs"; then
                    echo "==> Precompiled x86_64 liboqs already exists at $CUSTOM_HOME/_oqs, skipping build."
                    return 0
                fi
                ;;
            aarch64|arm64)
                if has_liboqs "$CUSTOM_HOME/_oqs_arm64"; then
                    echo "==> Precompiled aarch64 liboqs already exists at $CUSTOM_HOME/_oqs_arm64, skipping build."
                    return 0
                elif has_liboqs "$CUSTOM_HOME/_oqs"; then
                    echo "==> Precompiled aarch64 liboqs already exists at $CUSTOM_HOME/_oqs, skipping build."
                    return 0
                fi
                ;;
            *)
                echo "Unsupported architecture: $arch" >&2
                return 1
                ;;
        esac
    fi

    sudo apt-get update -y
    sudo apt-get install -y cmake ninja-build git build-essential libssl-dev

    if [ "$cross_compile" = true ]; then
        sudo apt-get install -y gcc-aarch64-linux-gnu g++-aarch64-linux-gnu
    fi

    mkdir -p "$CUSTOM_HOME/GitHub"
    cd "$CUSTOM_HOME/GitHub" || return 1

    # Clean clone if missing or re-fetching
    rm -rf liboqs
    git clone --depth 1 --branch 0.17.0 https://github.com/open-quantum-safe/liboqs.git

    case "$arch" in
        x86_64)
            echo "Building native x86_64 into $CUSTOM_HOME/_oqs..."
            rm -rf liboqs/build "$CUSTOM_HOME/_oqs"
            cmake -S liboqs -B liboqs/build -GNinja \
              -DBUILD_SHARED_LIBS=ON \
              -DOQS_MINIMAL_BUILD="KEM_ml_kem_768;KEM_ml_kem_1024" \
              -DOQS_BUILD_ONLY_LIB=ON \
              -DCMAKE_INSTALL_PREFIX="$CUSTOM_HOME/_oqs"
            nice -n 19 cmake --build liboqs/build -j1
            cmake --install liboqs/build

            if [ "$cross_compile" = true ]; then
                echo "Cross-compiling aarch64 into $CUSTOM_HOME/_oqs_arm64..."
                rm -rf liboqs/build "$CUSTOM_HOME/_oqs_arm64"
                cmake -S liboqs -B liboqs/build -GNinja \
                  -DCMAKE_SYSTEM_NAME=Linux \
                  -DCMAKE_SYSTEM_PROCESSOR=aarch64 \
                  -DCMAKE_C_COMPILER=aarch64-linux-gnu-gcc \
                  -DBUILD_SHARED_LIBS=ON \
                  -DOQS_USE_OPENSSL=OFF \
                  -DOQS_MINIMAL_BUILD="KEM_ml_kem_768;KEM_ml_kem_1024" \
                  -DOQS_BUILD_ONLY_LIB=ON \
                  -DCMAKE_INSTALL_PREFIX="$CUSTOM_HOME/_oqs_arm64"
                cmake --build liboqs/build -j"$(nproc)"
                cmake --install liboqs/build
            fi
            ;;
        aarch64|arm64)
            echo "Building native aarch64 into $CUSTOM_HOME/_oqs..."
            rm -rf liboqs/build "$CUSTOM_HOME/_oqs"
            cmake -S liboqs -B liboqs/build -GNinja \
              -DBUILD_SHARED_LIBS=ON \
              -DOQS_USE_OPENSSL=OFF \
              -DOQS_MINIMAL_BUILD="KEM_ml_kem_768;KEM_ml_kem_1024" \
              -DOQS_BUILD_ONLY_LIB=ON \
              -DCMAKE_INSTALL_PREFIX="$CUSTOM_HOME/_oqs"
            cmake --build liboqs/build -j"$(nproc)"
            cmake --install liboqs/build
            ;;
        *)
            echo "Unsupported architecture: $arch" >&2
            return 1
            ;;
    esac
}

install_dependency

echo "==> Installation complete! '$APP_NAME' is now available globally."
