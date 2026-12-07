@echo off
set NDK=C:\Users\30264\AppData\Local\Android\Sdk\ndk\28.2.13676358\toolchains\llvm\prebuilt\windows-x86_64\bin
"%NDK%\clang++.exe" -target aarch64-linux-android30 -shared -fPIC -O2 -std=c++17 -ffunction-sections -fdata-sections -Wl,--gc-sections -Wl,-soname,qnfix.so -o qnfix.so qnfix.cpp -llog -ldl
echo EXIT=%ERRORLEVEL%
