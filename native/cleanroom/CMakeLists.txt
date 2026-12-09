cmake_minimum_required(VERSION 3.16)
project(altbase_monero_wallet LANGUAGES CXX)

set(ALTBASE_MONERO_SOURCES
  altbase_monero_wallet.cpp
  monero_clean_binary.cpp
  monero_clean_crypto.cpp
  monero_clean_json.cpp
  monero_clean_proofs.cpp
  monero_clean_scan.cpp
  monero_clean_transaction.cpp
)

add_library(altbase_monero_wallet SHARED ${ALTBASE_MONERO_SOURCES})
target_compile_features(altbase_monero_wallet PRIVATE cxx_std_17)
target_compile_definitions(altbase_monero_wallet PRIVATE NDEBUG)
target_compile_options(altbase_monero_wallet PRIVATE
  -O2
  -fvisibility=hidden
  -ffunction-sections
  -fdata-sections
)
set_target_properties(altbase_monero_wallet PROPERTIES
  PREFIX ""
  OUTPUT_NAME "altbase_monero_wallet"
  CXX_VISIBILITY_PRESET hidden
  VISIBILITY_INLINES_HIDDEN YES
)

if(WIN32)
  enable_language(RC)
  set(ALTBASE_MONERO_NET_CORE "" CACHE FILEPATH "Windows Altbase networking library")
  if(NOT EXISTS "${ALTBASE_MONERO_NET_CORE}")
    message(FATAL_ERROR "Set ALTBASE_MONERO_NET_CORE to the staged Windows networking library")
  endif()
  target_sources(altbase_monero_wallet PRIVATE
    altbase_monero_wallet.def
    altbase_monero_wallet.rc
  )
  target_link_options(altbase_monero_wallet PRIVATE
    -static-libgcc
    -static-libstdc++
    -Wl,--gc-sections
    -Wl,--strip-debug
    -Wl,-Bstatic
    -lwinpthread
    -Wl,-Bdynamic
  )
  target_link_libraries(altbase_monero_wallet PRIVATE "${ALTBASE_MONERO_NET_CORE}" bcrypt)
  set_target_properties(altbase_monero_wallet PROPERTIES SUFFIX ".dll")
elseif(APPLE)
  target_link_options(altbase_monero_wallet PRIVATE
    -Wl,-dead_strip
    -Wl,-exported_symbol,_altbase_monero_wallet_free
    -Wl,-exported_symbol,_altbase_monero_wallet_request
  )
  set_target_properties(altbase_monero_wallet PROPERTIES SUFFIX ".dylib")
else()
  target_link_libraries(altbase_monero_wallet PRIVATE dl pthread)
  target_link_options(altbase_monero_wallet PRIVATE
    -static-libgcc
    -static-libstdc++
    -Wl,--gc-sections
    -Wl,--version-script,${CMAKE_CURRENT_SOURCE_DIR}/altbase_monero_wallet.map
  )
  set_target_properties(altbase_monero_wallet PROPERTIES SUFFIX ".so")
endif()

include(CTest)
if(BUILD_TESTING AND NOT CMAKE_CROSSCOMPILING)
  add_executable(monero_clean_binary_test
    monero_clean_binary_test.cpp
    monero_clean_binary.cpp
    monero_clean_crypto.cpp
  )
  target_compile_features(monero_clean_binary_test PRIVATE cxx_std_17)
  add_test(NAME monero_clean_binary COMMAND monero_clean_binary_test)

  add_executable(monero_clean_crypto_test
    monero_clean_crypto_test.cpp
    monero_clean_crypto.cpp
  )
  target_compile_features(monero_clean_crypto_test PRIVATE cxx_std_17)
  add_test(NAME monero_clean_crypto COMMAND monero_clean_crypto_test)

  add_executable(monero_clean_json_test
    monero_clean_json_test.cpp
    monero_clean_json.cpp
  )
  target_compile_features(monero_clean_json_test PRIVATE cxx_std_17)
  add_test(NAME monero_clean_json COMMAND monero_clean_json_test)

  add_executable(monero_clean_scan_test
    monero_clean_scan_test.cpp
    monero_clean_scan.cpp
    monero_clean_json.cpp
    monero_clean_crypto.cpp
  )
  target_compile_features(monero_clean_scan_test PRIVATE cxx_std_17)
  add_test(NAME monero_clean_scan COMMAND monero_clean_scan_test)
endif()
