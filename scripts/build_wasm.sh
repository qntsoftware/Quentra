#!/usr/bin/env bash
set -euo pipefail

mkdir -p build

emcc -O3 -Wall -Wextra -Werror -Iinclude \
  src/c/quentra_envelope.c \
  src/c/quentra_lane_weave_ref.c \
  src/c/quentra_tag_chain.c \
  src/c/quentra_keygen.c \
  src/c/quentra_orbital_key.c \
  src/c/quentra_vault_profiles.c \
  src/c/quentra_audit_helpers.c \
  src/asm/quentra_core_ref.c \
  src/cpp/quentra_domain_binder.cpp \
  src/cpp/quentra_defense_agent.cpp \
  src/cpp/quentra_e2ee_session.cpp \
  src/cpp/quentra_unified_mesh.cpp \
  src/cpp/quentra_engine.cpp \
  src/wasm/quentra_wasm.c \
  -s WASM=1 \
  -s MODULARIZE=1 \
  -s EXPORT_ES6=1 \
  -s ALLOW_MEMORY_GROWTH=1 \
  -s EXPORTED_RUNTIME_METHODS="['wasmMemory']" \
  -s EXPORTED_FUNCTIONS="['_quentra_wasm_alloc','_quentra_wasm_free','_quentra_packet_required_size','_quentra_ctx_create','_quentra_ctx_open','_quentra_ctx_destroy','_quentra_wasm_seal_with_entropy','_quentra_stream_create','_quentra_wasm_stream_create_with_entropy','_quentra_stream_push_chunk','_quentra_stream_pull_chunk','_quentra_stream_finish','_quentra_stream_epoch','_quentra_stream_destroy','_quentra_defense_create','_quentra_defense_record_event','_quentra_defense_recover_with_token','_quentra_defense_status','_quentra_defense_destroy','_quentra_orbital_open_with_ttl','_quentra_vault_seal_entry','_quentra_vault_open_entry','_quentra_e2ee_create','_quentra_e2ee_seal','_quentra_e2ee_open','_quentra_e2ee_epochs','_quentra_e2ee_destroy','_quentra_unified_mesh_create','_quentra_unified_mesh_seal','_quentra_unified_mesh_open','_quentra_unified_mesh_stream_push','_quentra_unified_mesh_stream_pull','_quentra_unified_mesh_status','_quentra_unified_mesh_destroy','_quentra_audit_ct_memcmp_matrix','_quentra_audit_zeroize_roundtrip','_quentra_audit_orbital_ttl_bounds']" \
  -o build/quentra.mjs

node tests/wasm_integration_test.mjs
