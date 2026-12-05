#!/usr/bin/env bash
set -euo pipefail

mkdir -p build

gcc -O3 -Wall -Wextra -Werror -Iinclude -std=c11 -c \
  src/c/quentra_envelope.c \
  src/c/quentra_tag_chain.c \
  src/c/quentra_keygen.c \
  src/c/quentra_orbital_key.c \
  src/c/quentra_vault_profiles.c \
  src/c/quentra_audit_helpers.c \
  src/asm/quentra_core_x86_64.s \
  src/asm/quentra_lane_weave_x86_64.s \
  src/wasm/quentra_wasm.c

g++ -O3 -Wall -Wextra -Werror -Iinclude -std=c++20 -c \
  src/cpp/quentra_domain_binder.cpp \
  src/cpp/quentra_defense_agent.cpp \
  src/cpp/quentra_e2ee_session.cpp \
  src/cpp/quentra_unified_mesh.cpp \
  src/cpp/quentra_engine.cpp \
  tests/quentra_test_suite.cpp

mv *.o build/

g++ -O3 -o build/quentra_test \
  build/quentra_envelope.o \
  build/quentra_tag_chain.o \
  build/quentra_keygen.o \
  build/quentra_orbital_key.o \
  build/quentra_vault_profiles.o \
  build/quentra_audit_helpers.o \
  build/quentra_core_x86_64.o \
  build/quentra_lane_weave_x86_64.o \
  build/quentra_wasm.o \
  build/quentra_domain_binder.o \
  build/quentra_defense_agent.o \
  build/quentra_e2ee_session.o \
  build/quentra_unified_mesh.o \
  build/quentra_engine.o \
  build/quentra_test_suite.o

./build/quentra_test
