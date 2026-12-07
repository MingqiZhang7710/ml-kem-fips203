cmake_minimum_required(VERSION 3.16)
project(ml-kem-fips203 VERSION 0.1.0 LANGUAGES C)

# ---------------------------------------------------------------------------
# Options
# ---------------------------------------------------------------------------
option(MLKEM_BUILD_TESTS "Build unit tests and the ACVP test driver" ON)
option(MLKEM_BUILD_BENCH "Build the benchmark" ON)
option(MLKEM_BUILD_FUZZ  "Build libFuzzer harnesses (clang or afl-clang-fast)" OFF)
option(MLKEM_BUILD_CT    "Build constant-time checks (Valgrind, dudect)" OFF)
set(MLKEM_SANITIZERS "" CACHE STRING
    "Comma-separated sanitizers, e.g. address,undefined or memory")
set(MLKEM_LIBOQS_DIR "" CACHE PATH
    "liboqs install prefix; enables differential tests and benchmark comparison")

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  set(MLKEM_WARNINGS -Wall -Wextra -Wpedantic -Wshadow -Wvla
      -Wstrict-prototypes -Wmissing-prototypes -Wconversion -Wsign-conversion)
endif()

if(MLKEM_SANITIZERS)
  add_compile_options(-fsanitize=${MLKEM_SANITIZERS} -fno-omit-frame-pointer
                      -fno-sanitize-recover=all)
  add_link_options(-fsanitize=${MLKEM_SANITIZERS})
  if(MLKEM_SANITIZERS MATCHES "memory")
    add_compile_options(-fsanitize-memory-track-origins=2)
  endif()
endif()

if(MLKEM_BUILD_FUZZ)
  if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "MLKEM_BUILD_FUZZ requires clang (or afl-clang-fast)")
  endif()
  # Coverage instrumentation for the library; harnesses add -fsanitize=fuzzer.
  add_compile_options(-fsanitize=fuzzer-no-link -g)
endif()

# ---------------------------------------------------------------------------
# Library
#   Common (parameter-independent) sources are compiled once. polyvec.c,
#   kpke.c and kem.c are compiled three times with MLKEM_K = 2, 3, 4.
# ---------------------------------------------------------------------------
set(MLKEM_COMMON_SRC
    src/ntt.c src/poly.c src/ct.c src/symmetric.c
    src/randombytes.c third_party/tiny_sha3/sha3.c)
set(MLKEM_PARAM_SRC src/polyvec.c src/kpke.c src/kem.c)

# mlkem_add_library(<target> <STATIC|SHARED> [extra compile definitions...])
function(mlkem_add_library target kind)
  add_library(${target}_common OBJECT ${MLKEM_COMMON_SRC})
  target_compile_definitions(${target}_common PRIVATE ${ARGN})
  target_include_directories(${target}_common PRIVATE include src)
  target_compile_options(${target}_common PRIVATE ${MLKEM_WARNINGS})
  # third-party code: keep it quiet
  set_source_files_properties(third_party/tiny_sha3/sha3.c TARGET_DIRECTORY ${target}_common
                              PROPERTIES COMPILE_OPTIONS "-w")
  set(objs $<TARGET_OBJECTS:${target}_common>)
  foreach(k 2 3 4)
    add_library(${target}_k${k} OBJECT ${MLKEM_PARAM_SRC})
    target_compile_definitions(${target}_k${k} PRIVATE MLKEM_K=${k} ${ARGN})
    target_include_directories(${target}_k${k} PRIVATE include src)
    target_compile_options(${target}_k${k} PRIVATE ${MLKEM_WARNINGS})
    list(APPEND objs $<TARGET_OBJECTS:${target}_k${k}>)
  endforeach()
  add_library(${target} ${kind} ${objs})
  target_include_directories(${target} PUBLIC include)
  if(WIN32)
    target_link_libraries(${target} PUBLIC bcrypt)
  endif()
endfunction()

mlkem_add_library(mlkem STATIC)

# liboqs (optional, reference implementation for differential testing)
if(MLKEM_LIBOQS_DIR)
  find_library(OQS_LIB NAMES oqs PATHS ${MLKEM_LIBOQS_DIR}/lib ${MLKEM_LIBOQS_DIR}/lib64
               NO_DEFAULT_PATH REQUIRED)
  add_library(oqs STATIC IMPORTED)
  set_target_properties(oqs PROPERTIES IMPORTED_LOCATION ${OQS_LIB}
                        INTERFACE_INCLUDE_DIRECTORIES ${MLKEM_LIBOQS_DIR}/include)
  message(STATUS "liboqs: ${OQS_LIB}")
endif()

# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
if(MLKEM_BUILD_TESTS)
  enable_testing()

  add_executable(test_unit tests/test_unit.c)
  target_compile_definitions(test_unit PRIVATE MLKEM_K=3)
  target_include_directories(test_unit PRIVATE src)
  target_compile_options(test_unit PRIVATE ${MLKEM_WARNINGS})
  target_link_libraries(test_unit PRIVATE mlkem)
  add_test(NAME unit COMMAND test_unit)

  add_executable(test_kem tests/test_kem.c)
  target_include_directories(test_kem PRIVATE src)
  target_compile_options(test_kem PRIVATE ${MLKEM_WARNINGS})
  target_link_libraries(test_kem PRIVATE mlkem)
  add_test(NAME kem COMMAND test_kem)

  # ACVP driver: a small CLI the Python script feeds hex test cases into.
  add_executable(acvp_cli tests/acvp/acvp_cli.c)
  target_compile_options(acvp_cli PRIVATE ${MLKEM_WARNINGS})
  target_link_libraries(acvp_cli PRIVATE mlkem)
  find_package(Python3 COMPONENTS Interpreter)
  if(Python3_FOUND)
    add_test(NAME acvp
             COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/acvp/run_acvp.py
                     --cli $<TARGET_FILE:acvp_cli>
                     --vectors ${CMAKE_CURRENT_SOURCE_DIR}/tests/acvp/vectors)
  endif()

  if(TARGET oqs)
    add_executable(test_diff_liboqs tests/test_diff_liboqs.c)
    target_compile_options(test_diff_liboqs PRIVATE ${MLKEM_WARNINGS})
    target_link_libraries(test_diff_liboqs PRIVATE mlkem oqs)
    add_test(NAME diff_liboqs COMMAND test_diff_liboqs 2000)
  endif()
endif()

# ---------------------------------------------------------------------------
# Benchmark
# ---------------------------------------------------------------------------
if(MLKEM_BUILD_BENCH)
  add_executable(bench bench/bench.c)
  target_compile_options(bench PRIVATE ${MLKEM_WARNINGS})
  target_link_libraries(bench PRIVATE mlkem)
  set_target_properties(bench PROPERTIES C_EXTENSIONS ON)
  if(TARGET oqs)
    target_compile_definitions(bench PRIVATE MLKEM_BENCH_LIBOQS)
    target_link_libraries(bench PRIVATE oqs)
  endif()
endif()

# ---------------------------------------------------------------------------
# Fuzzing (libFuzzer / AFL++)
# ---------------------------------------------------------------------------
if(MLKEM_BUILD_FUZZ)
  foreach(p 512 768 1024)
    foreach(h decaps ek dk roundtrip)
      add_executable(fuzz_${h}_${p} fuzz/fuzz_${h}.c)
      target_compile_definitions(fuzz_${h}_${p} PRIVATE MLKEM_FUZZ_P=${p})
      target_include_directories(fuzz_${h}_${p} PRIVATE src)
      target_compile_options(fuzz_${h}_${p} PRIVATE -fsanitize=fuzzer)
      target_link_options(fuzz_${h}_${p} PRIVATE -fsanitize=fuzzer)
      target_link_libraries(fuzz_${h}_${p} PRIVATE mlkem)
    endforeach()
    if(TARGET oqs)
      add_executable(fuzz_diff_${p} fuzz/fuzz_diff_liboqs.c)
      target_compile_definitions(fuzz_diff_${p} PRIVATE MLKEM_FUZZ_P=${p})
      target_include_directories(fuzz_diff_${p} PRIVATE src)
      target_compile_options(fuzz_diff_${p} PRIVATE -fsanitize=fuzzer)
      target_link_options(fuzz_diff_${p} PRIVATE -fsanitize=fuzzer)
      target_link_libraries(fuzz_diff_${p} PRIVATE mlkem oqs)
    endif()
  endforeach()
endif()

# ---------------------------------------------------------------------------
# Constant-time checks
# ---------------------------------------------------------------------------
if(MLKEM_BUILD_CT)
  # Library variant with Valgrind poison/declassify hooks enabled.
  mlkem_add_library(mlkem_ct STATIC MLKEM_CT_TESTING)
  add_executable(ct_valgrind ct/ct_valgrind.c)
  target_include_directories(ct_valgrind PRIVATE src)
  target_link_libraries(ct_valgrind PRIVATE mlkem_ct)

  add_executable(dudect_decaps ct/dudect_decaps.c)
  target_include_directories(dudect_decaps PRIVATE third_party/dudect)
  target_link_libraries(dudect_decaps PRIVATE mlkem m)
  # dudect.h uses POSIX APIs (open, read, ssize_t)
  set_target_properties(dudect_decaps ct_valgrind PROPERTIES C_EXTENSIONS ON)
  # Valgrind < 3.20 (e.g. 3.18 on Ubuntu 22.04) cannot read DWARF 5, which
  # clang >= 14 emits by default, and aborts before running. Use DWARF 4.
  if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    foreach(t mlkem_ct_common mlkem_ct_k2 mlkem_ct_k3 mlkem_ct_k4 ct_valgrind)
      target_compile_options(${t} PRIVATE -gdwarf-4)
    endforeach()
  endif()
endif()
