project(bcos-hotstuff VERSION ${VERSION})

find_package(Protobuf CONFIG REQUIRED)
find_package(jsoncpp  CONFIG REQUIRED)

# -------- proto 输入/输出根 --------
# 让 HOTSTUFF.proto 以 “bcos-hotstuff/...” 为前缀生成
set(PROTO_INPUT_ROOT   ${CMAKE_SOURCE_DIR}/bcos-hotstuff)
set(PROTO_OUTPUT_PATH  ${CMAKE_CURRENT_BINARY_DIR})

# 源 proto（相对 PROTO_INPUT_ROOT 的路径）
set(REL_HOTSTUFF_PROTO  bcos-hotstuff/hotstuff/protocol/proto/HOTSTUFF.proto)
set(ABS_HOTSTUFF_PROTO  ${PROTO_INPUT_ROOT}/${REL_HOTSTUFF_PROTO})
# pbft 的 Consensus.proto（仅做依赖，真正的编译在 pbft 工程中进行）
set(ABS_PBFT_CONS_PROTO ${CMAKE_SOURCE_DIR}/bcos-pbft/bcos-pbft/core/proto/Consensus.proto)

# 生成物路径：与 include "bcos-hotstuff/..." 完全一致
set(GEN_DIR ${PROTO_OUTPUT_PATH}/bcos-hotstuff/hotstuff/protocol/proto)
file(MAKE_DIRECTORY ${GEN_DIR})
set(HOTSTUFF_PB_CC ${GEN_DIR}/HOTSTUFF.pb.cc)
set(HOTSTUFF_PB_H  ${GEN_DIR}/HOTSTUFF.pb.h)

# 生成 HOTSTUFF.proto（其 import 的 bcos-pbft/* 通过 --proto_path=${CMAKE_SOURCE_DIR} 解析）
add_custom_command(
  OUTPUT ${HOTSTUFF_PB_CC} ${HOTSTUFF_PB_H}
  COMMAND protobuf::protoc
          --proto_path=${PROTO_INPUT_ROOT}    # 解析 "bcos-hotstuff/..."
          --proto_path=${CMAKE_SOURCE_DIR}/bcos-pbft    # 解析 "bcos-pbft/..." 等
          --cpp_out=${PROTO_OUTPUT_PATH}
          ${REL_HOTSTUFF_PROTO}
  DEPENDS ${ABS_HOTSTUFF_PROTO} ${ABS_PBFT_CONS_PROTO}
  COMMENT "Generating HOTSTUFF.pb.cc/.h from ${REL_HOTSTUFF_PROTO}"
  VERBATIM
)
add_custom_target(bcos_hotstuff_protos DEPENDS ${HOTSTUFF_PB_CC} ${HOTSTUFF_PB_H})

# -------- 源码/目标 --------
file(GLOB_RECURSE SRCS bcos-hotstuff/*.cpp)

add_library(${HOTSTUFF_TARGET} ${SRCS} ${HOTSTUFF_PB_CC})
add_dependencies(${HOTSTUFF_TARGET} bcos_hotstuff_protos)

# 确保先构建 pbft（其 Consensus.pb.cc/h 由 pbft 的 CMake 生成）
add_dependencies(${HOTSTUFF_TARGET} ${PBFT_TARGET})

# 公开包含目录：让 "bcos-hotstuff/..." 命中生成头，
# 同时把 pbft 的生成头（通常在 build/bcos-pbft/...）一并暴露给使用方
target_include_directories(${HOTSTUFF_TARGET}
  PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}                          # 解析 bcos-hotstuff/hotstuff/...
    ${CMAKE_SOURCE_DIR}                                  # 源码根，解析 bcos-hotstuff/...
    ${PROTO_OUTPUT_PATH}                                 # -> build/bcos-hotstuff/...
    ${CMAKE_BINARY_DIR}                                  # 兜底：build/ 作为根查 "bcos-pbft/..."
    ${CMAKE_BINARY_DIR}/bcos-pbft                        # 常见：build/bcos-pbft/... 结构
    $<TARGET_PROPERTY:${PBFT_TARGET},INTERFACE_INCLUDE_DIRECTORIES>
)

# 依赖库
target_link_libraries(${HOTSTUFF_TARGET}
  PUBLIC
    protobuf::libprotobuf
    ${PBFT_TARGET}
    ${TXPOOL_TARGET}
    ${LEDGER_TARGET}
    ${UTILITIES_TARGET}
    ${TOOL_TARGET}
    bcos-framework
    jsoncpp_static
)

# .pb.cc 不参与 Unity Build（可选）
set_source_files_properties(${HOTSTUFF_PB_CC} PROPERTIES SKIP_UNITY_BUILD_INCLUSION ON)
set_target_properties(${HOTSTUFF_TARGET} PROPERTIES UNITY_BUILD "ON")

# 测试（可选）
if (TESTS)
  enable_testing()
  set(CTEST_OUTPUT_ON_FAILURE TRUE)
  add_subdirectory(test)
endif()
