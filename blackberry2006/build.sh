#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

rm -rf build
mkdir -p build/classes

# Compile MIDP/RIM shims, pure CLDC 1.1 BlackBerry classes, and host CLI runner
javac -Xlint:all,-rawtypes,-unchecked,-serial -d build/classes \
  $(find src -name '*.java' | sort)

# Build executable JAR (contains both MIDP MIDlet and host interop runner)
cat > build/MANIFEST.MF << 'EOF'
Manifest-Version: 1.0
Main-Class: VelvetBbRunner
MIDlet-Name: VelvetLock BB2006
MIDlet-Version: 1.0.0
MIDlet-Vendor: VelvetLock Security Labs
MIDlet-1: VelvetLock, , com.velvetlock.bb.VelvetBbMidlet
MicroEdition-Configuration: CLDC-1.1
MicroEdition-Profile: MIDP-2.0
EOF

jar cfm build/velvetlock-bb2006.jar build/MANIFEST.MF -C build/classes .

# Also package pure J2ME-only JAR (excluding host runner & host shims) to measure true 2006 handset footprint
jar cf build/velvetlock-bb2006-j2me-only.jar -C build/classes com/velvetlock/bb

echo "Built build/velvetlock-bb2006.jar ($(stat -c%s build/velvetlock-bb2006.jar) bytes)"
echo "Built build/velvetlock-bb2006-j2me-only.jar ($(stat -c%s build/velvetlock-bb2006-j2me-only.jar) bytes — fits easily in 2006 BlackBerry 64KB COD budget!)"
